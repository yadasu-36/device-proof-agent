use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=src/platform/Device.swift");
    if env::var("CARGO_CFG_TARGET_OS").unwrap() != "macos" {
        return;
    }
    let architecture = match env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        other => panic!("unsupported macOS architecture {other}"),
    };
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let compiler = Command::new("xcrun")
        .args(["--find", "swiftc"])
        .output()
        .unwrap();
    assert!(compiler.status.success(), "Swift compiler unavailable");
    let swift = PathBuf::from(String::from_utf8(compiler.stdout).unwrap().trim());
    let libraries = swift.parent().unwrap().join("../lib/swift/macosx");
    let status = Command::new("xcrun")
        .args(["--sdk", "macosx", "swiftc"])
        .args([
            "-parse-as-library",
            "-O",
            "-emit-library",
            "-static",
            "-target",
        ])
        .arg(format!("{architecture}-apple-macosx11.0"))
        .args([
            "-module-name",
            "DevicePlatform",
            "src/platform/Device.swift",
            "-o",
        ])
        .arg(output.join("libDevicePlatform.a"))
        .status()
        .unwrap();
    assert!(status.success(), "macOS device provider build failed");
    println!("cargo:rustc-link-search=native={}", output.display());
    println!("cargo:rustc-link-search=native={}", libraries.display());
    println!("cargo:rustc-link-search=native=/usr/lib/swift");
    println!("cargo:rustc-link-lib=static=DevicePlatform");
    for framework in [
        "CryptoKit",
        "LocalAuthentication",
        "Security",
        "CoreFoundation",
        "Foundation",
        "IOKit",
    ] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
}
