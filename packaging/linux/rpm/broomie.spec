%{!?_userunitdir:%global _userunitdir /usr/lib/systemd/user}
%{!?_unitdir:%global _unitdir /usr/lib/systemd/system}
%{!?_metainfodir:%global _metainfodir %{_datadir}/metainfo}

Name:           broomie
Version:        2.9.1
Release:        1%{?dist}
Summary:        Cross-platform system/dev cleaner, resource monitor, agent reaper, and recovery suite

License:        GPL-3.0-only
URL:            https://github.com/era-oss/broomie
Source0:        https://github.com/era-oss/broomie/archive/refs/tags/v%{version}.tar.gz

BuildRequires:  cargo
BuildRequires:  rust
BuildRequires:  pkgconf-pkg-config
BuildRequires:  libxkbcommon-devel
BuildRequires:  wayland-devel
BuildRequires:  libX11-devel
BuildRequires:  libxcb-devel
BuildRequires:  fontconfig-devel
BuildRequires:  systemd-rpm-macros

%description
Broomie is a safe, local-first system and developer-cache cleaner, live resource
monitor, coding-agent process reaper, disk space analyzer, read-only data
recovery toolkit, and read-only Model Context Protocol (MCP) server.

%package gui
Summary:        Native GPU desktop UI for Broomie
Requires:       %{name} = %{version}-%{release}

%description gui
Native GPU desktop application (dev.broomie.app) for Broomie.

# These are prebuilt release binaries; a debuginfo subpackage would be empty and rpmbuild
# aborts on the generated `debugfiles.list`.
%global debug_package %{nil}

%prep
%autosetup -n %{name}-%{version}

%build
cargo build --locked --release -p broomie-cli -p broomie-gui -p broomie-helper

%install
# `%build` inherits the caller's CARGO_TARGET_DIR (CI points it at a pre-warmed shared target
# directory), so resolve the binaries from there and fall back to the in-tree `target/`.
release_dir="${CARGO_TARGET_DIR:-target}/release"
install -Dm755 "$release_dir/broomie" %{buildroot}%{_bindir}/broomie
install -Dm755 "$release_dir/broomie-helper" %{buildroot}%{_bindir}/broomie-helper
install -Dm755 "$release_dir/broomie-gui" %{buildroot}%{_bindir}/broomie-gui
install -Dm644 packaging/man/broomie.1 %{buildroot}%{_mandir}/man1/broomie.1
install -Dm644 packaging/linux/broomie.service %{buildroot}%{_userunitdir}/broomie.service
install -Dm644 packaging/linux/broomie-helper.service %{buildroot}%{_unitdir}/broomie-helper.service
install -Dm644 assets/linux/broomie.desktop %{buildroot}%{_datadir}/applications/dev.broomie.app.desktop
install -Dm644 packaging/linux/dev.broomie.app.metainfo.xml %{buildroot}%{_metainfodir}/dev.broomie.app.metainfo.xml
install -Dm644 assets/icons/broomie.svg %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/broomie.svg
install -Dm644 assets/icons/broomie-256.png %{buildroot}%{_datadir}/icons/hicolor/256x256/apps/broomie.png

%{buildroot}%{_bindir}/broomie completions bash | install -Dm644 /dev/stdin %{buildroot}%{_datadir}/bash-completion/completions/broomie
%{buildroot}%{_bindir}/broomie completions zsh | install -Dm644 /dev/stdin %{buildroot}%{_datadir}/zsh/site-functions/_broomie
%{buildroot}%{_bindir}/broomie completions fish | install -Dm644 /dev/stdin %{buildroot}%{_datadir}/fish/vendor_completions.d/broomie.fish

%files
%license LICENSE
%{_bindir}/broomie
%{_bindir}/broomie-helper
%{_mandir}/man1/broomie.1*
%{_userunitdir}/broomie.service
%{_unitdir}/broomie-helper.service
%{_datadir}/bash-completion/completions/broomie
%{_datadir}/zsh/site-functions/_broomie
%{_datadir}/fish/vendor_completions.d/broomie.fish

%files gui
%license LICENSE
%{_bindir}/broomie-gui
%{_datadir}/applications/dev.broomie.app.desktop
%{_metainfodir}/dev.broomie.app.metainfo.xml
%{_datadir}/icons/hicolor/scalable/apps/broomie.svg
%{_datadir}/icons/hicolor/256x256/apps/broomie.png

%changelog
* Mon Dec 28 2026 Broomie Contributors <maintainers@era-oss.dev> - 2.9.1-1
- Release v2.9.1

* Sun Dec 27 2026 Broomie Contributors <maintainers@era-oss.dev> - 2.9.0-1
- Release v2.9.0

* Sat Dec 26 2026 Broomie Contributors <maintainers@era-oss.dev> - 2.8.2-1
- Release v2.8.2

* Fri Dec 25 2026 Broomie Contributors <maintainers@era-oss.dev> - 2.8.1-1
- Release v2.8.1

* Fri Dec 25 2026 Broomie Contributors <maintainers@era-oss.dev> - 2.8.0-1
- Release v2.8.0

* Thu Dec 24 2026 Broomie Contributors <maintainers@era-oss.dev> - 2.7.0-1
- Release v2.7.0

* Thu Dec 24 2026 Broomie Contributors <maintainers@era-oss.dev> - 2.6.0-1
- Release v2.6.0

* Wed Dec 23 2026 Broomie Contributors <maintainers@era-oss.dev> - 2.5.0-1
- Release v2.5.0

* Tue Dec 22 2026 Broomie Contributors <maintainers@era-oss.dev> - 2.4.1-1
- Release v2.4.1

* Sun Dec 20 2026 Broomie Contributors <maintainers@era-oss.dev> - 2.4.0-1
- Release v2.4.0

* Sun Dec 20 2026 Broomie Contributors <maintainers@era-oss.dev> - 2.3.0-1
- Release v2.3.0

* Sat Dec 19 2026 Broomie Contributors <maintainers@era-oss.dev> - 2.2.0-1
- Release v2.2.0

* Sat Dec 19 2026 Broomie Contributors <maintainers@era-oss.dev> - 2.1.0-1
- Release v2.1.0

* Sat Dec 19 2026 Broomie Contributors <maintainers@era-oss.dev> - 2.0.1-1
- Release v2.0.1

* Fri Dec 18 2026 Broomie Contributors <maintainers@era-oss.dev> - 2.0.0-1
- Release v2.0.0

* Thu Dec 17 2026 Broomie Contributors <maintainers@era-oss.dev> - 1.6.1-1
- Release v1.6.1

* Thu Dec 17 2026 Broomie Contributors <maintainers@era-oss.dev> - 1.6.0-1
- Release v1.6.0

* Wed Dec 16 2026 Broomie Contributors <maintainers@era-oss.dev> - 1.5.0-1
- Release v1.5.0

* Tue Dec 15 2026 Broomie Contributors <maintainers@era-oss.dev> - 1.4.0-1
- Release v1.4.0

* Mon Dec 14 2026 Broomie Contributors <maintainers@era-oss.dev> - 1.3.0-1
- Release v1.3.0

* Mon Dec 14 2026 Broomie Contributors <maintainers@era-oss.dev> - 1.2.3-1
- Release v1.2.3

* Sun Dec 13 2026 Broomie Contributors <maintainers@era-oss.dev> - 1.2.2-1
- Release v1.2.2

* Fri Dec 11 2026 Broomie Contributors <maintainers@era-oss.dev> - 1.2.1-1
- Release v1.2.1

* Fri Dec 11 2026 Broomie Contributors <maintainers@era-oss.dev> - 1.2.0-1
- Release v1.2.0

* Tue Dec 08 2026 Broomie Contributors <maintainers@era-oss.dev> - 1.1.0-1
- Release v1.1.0

* Mon Dec 07 2026 Broomie Contributors <maintainers@era-oss.dev> - 1.0.0-1
- Initial v1.0.0 GA release
