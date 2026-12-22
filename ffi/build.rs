#![forbid(unsafe_code)]

use std::{env, process::Command};

fn main() {
    // Match the root advisory exception for curve25519-dalek (RUSTSEC-2026-0620).
    let compiler = env::var_os("RUSTC").expect("Cargo sets RUSTC");
    let version = Command::new(compiler)
        .arg("--version")
        .output()
        .expect("cannot query rustc version");
    assert!(
        version.status.success()
            && String::from_utf8_lossy(&version.stdout)
                .strip_prefix("rustc ")
                .and_then(|text| text.split_once(' '))
                .is_some_and(|(release, _)| {
                    release.split('.').count() == 3
                        && release.split('.').all(|n| n.parse::<u32>().is_ok())
                }),
        "tailcat-ffi requires stable Rust"
    );
}
