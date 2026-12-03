use std::{env, path::PathBuf, process::Command};

fn main() {
    if !matches!(env::var("CARGO_CFG_TARGET_OS").as_deref(), Ok("macos")) {
        return;
    }

    let source = "src/browser_signature.swift";
    println!("cargo:rerun-if-changed={source}");
    for name in ["MACOSX_DEPLOYMENT_TARGET", "SDKROOT", "DEVELOPER_DIR", "TOOLCHAINS"] {
        println!("cargo:rerun-if-env-changed={name}");
    }

    let sdk = xcrun("--show-sdk-path", None);
    let swiftc = xcrun("--find", Some("swiftc"));
    let toolchain = swiftc
        .parent()
        .and_then(|path| path.parent())
        .expect("Swift toolchain");
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86_64") => "x86_64",
        _ => panic!("unsupported macOS architecture"),
    };
    let minimum_version = env::var("MACOSX_DEPLOYMENT_TARGET").unwrap_or_else(|_| "15.0".into());
    let target = format!("{arch}-apple-macosx{minimum_version}");
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output directory"));
    let status = Command::new(&swiftc)
        .args(["-sdk"])
        .arg(&sdk)
        .args(["-target", &target, "-module-name", "CredPivotBrowserSignature"])
        .args(["-parse-as-library", "-emit-library", "-static", "-O", source, "-o"])
        .arg(out_dir.join("libcredpivot_browser_signature.a"))
        .status()
        .expect("run Swift compiler for the macOS browser verifier");
    assert!(status.success(), "could not build the macOS browser verifier");

    for path in [out_dir, sdk.join("usr/lib/swift"), toolchain.join("lib/swift/macosx")] {
        println!("cargo:rustc-link-search=native={}", path.display());
    }
    println!("cargo:rustc-link-lib=static=credpivot_browser_signature");
    println!("cargo:rustc-link-lib=dylib=swiftCore");
    for framework in ["CoreFoundation", "Foundation", "Security", "LightweightCodeRequirements"] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
    println!("cargo:rustc-link-arg=-Wl,-rpath,/usr/lib/swift");
}

fn xcrun(option: &str, argument: Option<&str>) -> PathBuf {
    let output = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "macosx", option])
        .args(argument)
        .output()
        .expect("run xcrun");
    assert!(
        output.status.success(),
        "xcrun {option}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    PathBuf::from(String::from_utf8(output.stdout).expect("UTF-8 Xcode path").trim())
}
