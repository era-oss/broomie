//! Embeds the Broomie Windows icon resource into `broomie-gui.exe`.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    #[cfg(target_os = "windows")]
    {
        println!("cargo:rerun-if-changed=../../assets/icons/broomie.ico");
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../assets/icons/broomie.ico");
        if let Err(err) = res.compile() {
            println!("cargo:warning=failed to embed broomie.ico Windows resource: {err}");
        }
    }
}
