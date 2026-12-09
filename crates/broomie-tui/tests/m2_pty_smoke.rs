#[cfg(unix)]
mod unix_pty_smoke {
    use std::ffi::{CStr, CString, c_char, c_int, c_ulong, c_ushort};
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use broomie_core::MockCoreBackend;
    use broomie_tui::{CrosstermTerminalOps, TabId, TerminalGuard, TerminalOps, run_tui};

    const CHILD_ENV: &str = "BROOMIE_M2_PTY_CHILD";
    const READY_MARKER: &str = "M2_PTY_READY_FOR_RUN_TUI";
    const DONE_MARKER: &str = "M2_PTY_RESTORED_COOKED_OK";
    const ENTER_ALT_SCREEN: &str = "\x1b[?1049h";
    const LEAVE_ALT_SCREEN: &str = "\x1b[?1049l";

    const O_RDWR: c_int = 2;

    #[cfg(target_os = "linux")]
    const O_NOCTTY: c_int = 256;
    #[cfg(target_os = "macos")]
    const O_NOCTTY: c_int = 0x0002_0000;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    const O_NOCTTY: c_int = 0;

    #[cfg(target_os = "linux")]
    const TIOCSCTTY: c_ulong = 0x540E;
    #[cfg(target_os = "macos")]
    const TIOCSCTTY: c_ulong = 0x2000_7461;

    #[cfg(target_os = "linux")]
    const TIOCSWINSZ: c_ulong = 0x5414;
    #[cfg(target_os = "macos")]
    const TIOCSWINSZ: c_ulong = 0x8008_7467;

    #[repr(C)]
    struct Winsize {
        ws_row: c_ushort,
        ws_col: c_ushort,
        ws_xpixel: c_ushort,
        ws_ypixel: c_ushort,
    }

    unsafe extern "C" {
        fn posix_openpt(flags: c_int) -> c_int;
        fn grantpt(fd: c_int) -> c_int;
        fn unlockpt(fd: c_int) -> c_int;
        fn ptsname(fd: c_int) -> *const c_char;
        fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
        fn close(fd: c_int) -> c_int;
        fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
        fn setsid() -> c_int;
        fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    }

    fn open_pty_pair() -> Result<(OwnedFd, OwnedFd, CString), Box<dyn std::error::Error>> {
        // SAFETY: `posix_openpt` with `O_RDWR | O_NOCTTY` allocates a new PTY master fd cleanly.
        let master_raw = unsafe { posix_openpt(O_RDWR | O_NOCTTY) };
        if master_raw < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: `master_raw` is a newly opened, unowned valid file descriptor.
        let master = unsafe { OwnedFd::from_raw_fd(master_raw) };

        // SAFETY: `master.as_raw_fd()` is an open PTY master fd valid for grantpt/unlockpt/ptsname.
        let (grant_rc, unlock_rc, slave_cstr) = unsafe {
            let g = grantpt(master.as_raw_fd());
            let u = unlockpt(master.as_raw_fd());
            let ptr = ptsname(master.as_raw_fd());
            let cstr = if ptr.is_null() {
                None
            } else {
                Some(CStr::from_ptr(ptr).to_owned())
            };
            (g, u, cstr)
        };
        if grant_rc != 0 || unlock_rc != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let slave_name = slave_cstr.ok_or("ptsname returned null")?;

        // SAFETY: `slave_name` is a valid NUL-terminated path returned by `ptsname`.
        let slave_raw = unsafe { open(slave_name.as_ptr(), O_RDWR | O_NOCTTY) };
        if slave_raw < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: `slave_raw` is a newly opened, unowned valid file descriptor.
        let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };

        let ws = Winsize {
            ws_row: 30,
            ws_col: 120,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `TIOCSWINSZ` takes a pointer to an initialized `Winsize` struct on a valid PTY fd.
        let ws_rc = unsafe { ioctl(master.as_raw_fd(), TIOCSWINSZ, &ws) };
        if ws_rc != 0 {
            return Err(std::io::Error::last_os_error().into());
        }

        Ok((master, slave, slave_name))
    }

    fn read_stty_a() -> Result<String, Box<dyn std::error::Error>> {
        let out = Command::new("stty")
            .arg("-a")
            .stdin(Stdio::inherit())
            .stderr(Stdio::piped())
            .output()?;
        if !out.status.success() {
            return Err(format!(
                "stty -a failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn run_child_in_pty() -> Result<(), Box<dyn std::error::Error>> {
        assert!(std::io::IsTerminal::is_terminal(&std::io::stdin()));
        assert!(std::io::IsTerminal::is_terminal(&std::io::stdout()));

        let has_flag =
            |stty_out: &str, flag: &str| stty_out.split_whitespace().any(|tok| tok == flag);
        let is_cooked = |stty_out: &str| {
            !has_flag(stty_out, "-icanon")
                && has_flag(stty_out, "icanon")
                && !has_flag(stty_out, "-echo")
                && has_flag(stty_out, "echo")
        };
        let is_raw = |stty_out: &str| has_flag(stty_out, "-icanon") && has_flag(stty_out, "-echo");

        let initial_stty = read_stty_a()?;
        assert!(
            is_cooked(&initial_stty),
            "expected cooked icanon/echo mode initially, got: {initial_stty}"
        );

        // 1. Exercise CrosstermTerminalOps directly (enter + leave), then TerminalGuard Drop restoration.
        let mut direct_ops = CrosstermTerminalOps;
        direct_ops.enter()?;
        let direct_raw = read_stty_a()?;
        assert!(
            is_raw(&direct_raw),
            "CrosstermTerminalOps::enter must enable raw mode, got: {direct_raw}"
        );
        direct_ops.leave()?;
        let after_leave = read_stty_a()?;
        assert!(
            is_cooked(&after_leave),
            "CrosstermTerminalOps::leave must restore cooked mode, got: {after_leave}"
        );

        {
            let guard = TerminalGuard::enter()?;
            assert!(guard.is_active());
            let raw_stty = read_stty_a()?;
            assert!(
                is_raw(&raw_stty),
                "TerminalGuard::enter must put PTY into raw mode (-icanon -echo), got: {raw_stty}"
            );
        }

        let after_guard_stty = read_stty_a()?;
        assert!(
            is_cooked(&after_guard_stty),
            "TerminalGuard Drop must restore cooked icanon/echo mode, got: {after_guard_stty}"
        );

        // Signal parent that TerminalGuard phase completed and run_tui is starting.
        println!("{READY_MARKER}");
        std::io::stdout().flush()?;

        // 2. Exercise full run_tui startup, frame render, and clean `'q'` quit inside real PTY.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let tui_res = rt.block_on(async {
            let backend = Arc::new(MockCoreBackend::new());
            tokio::time::timeout(
                Duration::from_secs(8),
                run_tui(backend, Some(TabId::Dashboard)),
            )
            .await
        });
        match tui_res {
            Ok(inner) => inner?,
            Err(elapsed) => {
                return Err(format!("run_tui timed out waiting for quit: {elapsed}").into());
            }
        }

        let final_stty = read_stty_a()?;
        assert!(
            is_cooked(&final_stty),
            "run_tui exit must restore cooked terminal settings, got: {final_stty}"
        );

        println!("{DONE_MARKER}");
        std::io::stdout().flush()?;
        Ok(())
    }

    #[test]
    fn pty_crossterm_terminal_guard_and_run_tui_quit_restores_tty()
    -> Result<(), Box<dyn std::error::Error>> {
        if std::env::var_os(CHILD_ENV).is_some() {
            return run_child_in_pty();
        }

        let (master, slave, _slave_name) = open_pty_pair()?;
        let master_raw: RawFd = master.as_raw_fd();
        let slave_raw: RawFd = slave.as_raw_fd();

        let exe = std::env::current_exe()?;
        let mut cmd = Command::new(exe);
        cmd.args([
            "unix_pty_smoke::pty_crossterm_terminal_guard_and_run_tui_quit_restores_tty",
            "--exact",
            "--nocapture",
        ])
        .env(CHILD_ENV, "1")
        .env("TERM", "xterm-256color")
        .env("NO_COLOR", "1");

        // SAFETY: `pre_exec` runs strictly in the forked child before `execve` and invokes only
        // async-signal-safe POSIX fd/session syscalls (`setsid`, `ioctl`, `dup2`, `close`) on valid
        // inherited descriptors (`master_raw`, `slave_raw`).
        unsafe {
            cmd.pre_exec(move || {
                if setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if ioctl(slave_raw, TIOCSCTTY, 0 as c_int) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                for target_fd in [0, 1, 2] {
                    if dup2(slave_raw, target_fd) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                if master_raw > 2 {
                    let _ = close(master_raw);
                }
                if slave_raw > 2 {
                    let _ = close(slave_raw);
                }
                Ok(())
            });
        }

        let mut child = cmd.spawn()?;
        // Close parent's reference to slave so EOF reaches master when child exits.
        drop(slave);

        // SAFETY: `master` owns the PTY master fd; duplicating it to `File` after `into_raw_fd`
        // keeps exclusive ownership cleanly until `master_writer`/`reader_thread` finish.
        let mut master_file = File::from(master);
        let mut master_reader = master_file.try_clone()?;

        let (chunk_tx, chunk_rx) = mpsc::channel::<Vec<u8>>();
        let reader_handle = std::thread::spawn(move || {
            let mut captured = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match master_reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let slice = buf[..n].to_vec();
                        captured.extend_from_slice(&slice);
                        drop(chunk_tx.send(slice));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            captured
        });

        let mut transcript = String::new();
        let mut dsr_scan_pos = 0usize;
        let mut quit_sent = false;
        let deadline = Instant::now() + Duration::from_secs(12);

        while Instant::now() < deadline {
            if let Ok(chunk) = chunk_rx.recv_timeout(Duration::from_millis(50)) {
                transcript.push_str(&String::from_utf8_lossy(&chunk));
                while let Some(rel) = transcript[dsr_scan_pos..].find("\x1b[6n") {
                    // Respond to crossterm cursor position DSR (`CSI 6 n`) so `Terminal::new` succeeds.
                    master_file.write_all(b"\x1b[1;1R")?;
                    master_file.flush()?;
                    dsr_scan_pos += rel + 4;
                }
                if !quit_sent
                    && let Some(ready_pos) = transcript.find(READY_MARKER)
                    && dsr_scan_pos > ready_pos
                    && transcript[ready_pos..].contains(ENTER_ALT_SCREEN)
                {
                    // Brief pause so `run_tui`'s Crossterm EventStream is polling stdin before `'q'`.
                    std::thread::sleep(Duration::from_millis(100));
                    master_file.write_all(b"q")?;
                    master_file.flush()?;
                    quit_sent = true;
                }
            }
            if let Some(status) = child.try_wait()? {
                drop(master_file);
                let final_bytes = reader_handle.join().unwrap_or_else(|_| Vec::new());
                let full_out = String::from_utf8_lossy(&final_bytes);
                assert!(
                    status.success(),
                    "PTY child failed ({status}); captured output:\n{full_out}"
                );
                assert!(quit_sent, "parent never observed run_tui enter alt screen");
                assert!(full_out.contains(ENTER_ALT_SCREEN));
                assert!(full_out.contains(LEAVE_ALT_SCREEN));
                assert!(
                    full_out.contains(DONE_MARKER),
                    "expected cooked mode restoration marker, got:\n{full_out}"
                );
                return Ok(());
            }
        }

        drop(child.kill());
        drop(child.wait());
        drop(master_file);
        let final_bytes = reader_handle.join().unwrap_or_default();
        Err(format!(
            "timed out waiting for PTY child exit (quit_sent={quit_sent}); output:\n{}",
            String::from_utf8_lossy(&final_bytes)
        )
        .into())
    }
}
