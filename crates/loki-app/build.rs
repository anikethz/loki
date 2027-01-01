//! Gives the Windows program its icon and name.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../assets/loki.ico");
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        let mut resource = winresource::WindowsResource::new();
        resource
            .set_icon("../../assets/loki.ico")
            .set("ProductName", "Loki")
            .set("FileDescription", "Loki password manager");
        if let Err(error) = resource.compile() {
            println!("cargo:warning=the program icon was not embedded: {error}");
        }
    }
}
