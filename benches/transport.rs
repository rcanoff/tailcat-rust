//! Run on a dedicated Unix host with Go installed. The reference dependency
//! and its build artifacts belong to the separate, unpublished probe crate.
use std::{path::Path, process::Command};

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let out = root.join("target/transport-probe");
    let build = Command::new(env!("CARGO"))
        .current_dir(root)
        .args([
            "build",
            "--release",
            "--locked",
            "--manifest-path",
            "interop/bench/Cargo.toml",
            "--target-dir",
        ])
        .arg(&out)
        .status()
        .expect("start Cargo");
    assert!(build.success(), "failed to build measurement peer");
    let result = Command::new("go")
        .current_dir(root.join("interop/go"))
        .env("TAILCAT_PROBE", out.join("release/tailcat-probe"))
        .args([
            "test",
            "-run",
            "^$",
            "-bench",
            "^BenchmarkTransport$",
            "-benchtime=1x",
            "-count=1",
            "-timeout=4m",
            "-v",
            ".",
        ])
        .output()
        .expect("start Go benchmark");
    let log = String::from_utf8_lossy(&result.stdout);
    print!("{log}");
    eprint!("{}", String::from_utf8_lossy(&result.stderr));
    assert!(
        result.status.success()
            && log.contains("transport_09: budgets and exact relay delivery verified"),
        "incomplete transport benchmark"
    );
}
