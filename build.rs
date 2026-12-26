fn main() {
    println!("cargo:rerun-if-changed=native/src/atem_rtm.cpp");
    println!("cargo:rerun-if-changed=native/src/atem_rtm_real.cpp");
    println!("cargo:rerun-if-changed=native/include/atem_rtm.h");

    let use_real_rtm = std::env::var("CARGO_FEATURE_REAL_RTM").is_ok();

    let mut build = cc::Build::new();
    build
        .cpp(true)
        .include("native/include")
        .flag_if_supported("-std=c++17")
        .flag_if_supported("-Wall")
        .flag_if_supported("-Wextra")
        .flag_if_supported("-Wpedantic");

    if use_real_rtm {
        build
            .file("native/src/atem_rtm_real.cpp")
            .include("native/third_party/agora/rtm_linux/rtm/sdk/high_level_api/include");
        build.compile("atem_rtm");

        // Link against Agora RTM SDK shared libraries
        let sdk_dir = std::path::PathBuf::from("native/third_party/agora/rtm_linux/rtm/sdk");
        let sdk_abs = std::fs::canonicalize(&sdk_dir)
            .unwrap_or_else(|_| std::path::PathBuf::from(&sdk_dir));
        println!("cargo:rustc-link-search=native={}", sdk_abs.display());
        println!("cargo:rustc-link-lib=dylib=agora_rtm_sdk");
        println!("cargo:rustc-link-lib=dylib=aosl");

        // Set rpath so the binary can locate the SDK .so at runtime
        println!(
            "cargo:rustc-link-arg=-Wl,-rpath,{}",
            sdk_abs.display()
        );
        println!("cargo:rustc-link-arg=-Wl,-rpath,$ORIGIN/../native/third_party/agora/rtm_linux/rtm/sdk");
    } else {
        build.file("native/src/atem_rtm.cpp");
        build.compile("atem_rtm_stub");
    }

    println!("cargo:rerun-if-changed={ENCLAVE}");
    if std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "macos") {
        enclave();
    }
}

/// The Secure Enclave's calls (src/machine_proof/enclave.rs).
const ENCLAVE: &str = "src/machine_proof/enclave.swift";

/// Compiles [`ENCLAVE`] for the target's architecture into a static library,
/// and tells the linker where Swift's own libraries are.
fn enclave() {
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("cargo sets OUT_DIR"));
    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        _ => "x86_64",
    };
    // The oldest macOS Atem runs on: .cargo/config.toml.
    let target = format!("{arch}-apple-macosx11.0");
    let library = out.join("libatem_enclave.a");
    let library = library.to_str().expect("a UTF-8 OUT_DIR");
    xcrun(&[
        "swiftc",
        "-O",
        "-parse-as-library",
        "-static",
        "-emit-library",
        "-module-name",
        "atem_enclave",
        "-target",
        &target,
        "-o",
        library,
        ENCLAVE,
    ]);
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=atem_enclave");
    println!(
        "cargo:rustc-link-search=native={}/usr/lib/swift",
        xcrun(&["--show-sdk-path"])
    );
    let compiler = std::path::PathBuf::from(xcrun(&["--find", "swiftc"]));
    let toolchain = compiler.ancestors().nth(2).expect("swiftc is in usr/bin");
    println!(
        "cargo:rustc-link-search=native={}",
        toolchain.join("lib/swift/macosx").display()
    );
}

/// What `xcrun` for the macOS SDK prints for `args`.
fn xcrun(args: &[&str]) -> String {
    let output = std::process::Command::new("xcrun")
        .args(["--sdk", "macosx"])
        .args(args)
        .stderr(std::process::Stdio::inherit())
        .output()
        .expect("xcrun (Xcode's command line tools) runs");
    assert!(output.status.success(), "xcrun {args:?} failed");
    let printed = String::from_utf8(output.stdout).expect("a UTF-8 path");
    printed.trim().to_owned()
}
