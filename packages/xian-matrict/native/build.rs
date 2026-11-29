//! Build the same fixed C engine for Rust application and wallet targets.
use std::{env, fs, path::Path};
fn main() {
    let native = Path::new("native");
    println!("cargo:rerun-if-changed=native");
    let target = env::var("TARGET").expect("Cargo target");
    let mut build = cc::Build::new();
    if target.ends_with("-msvc") {
        // The upstream sampler uses Clang/GCC vector types. clang's GNU driver
        // targets the native Windows ABI and links against the host MSVC CRT.
        build.compiler("clang").flag(format!("--target={target}"));
    }
    build
        .std("c11")
        .opt_level(3)
        .include(native)
        .include(native.join("ref"))
        .include(native.join("portable"))
        .flag("-include")
        .flag("native/namespace.h")
        .flag("-fwrapv")
        .flag("-fno-strict-aliasing")
        .flag("-ffp-contract=off")
        .flag_if_supported("-Wno-psabi")
        .warnings(false);
    if target == "wasm32-unknown-unknown" {
        build
            .include(native.join("freestanding"))
            .flag("-ffreestanding");
    }
    for dir in [
        native.to_owned(),
        native.join("ref"),
        native.join("portable"),
    ] {
        let mut files: Vec<_> = fs::read_dir(dir)
            .expect("native source")
            .map(|p| p.unwrap().path())
            .filter(|p| p.extension().is_some_and(|s| s == "c"))
            .collect();
        files.sort();
        for f in files {
            build.file(f);
        }
    }
    build.compile("xian_matrict");
    if !target.starts_with("wasm32") && !target.contains("windows") {
        println!("cargo:rustc-link-lib=m");
    }
}
