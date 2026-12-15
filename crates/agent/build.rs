fn main() {
    println!("cargo:rerun-if-changed=src/ssh_broker_mach.c");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        cc::Build::new()
            .file("src/ssh_broker_mach.c")
            .flag_if_supported("-Wno-deprecated-declarations")
            .compile("credpivot_ssh_mach");
    }
}
