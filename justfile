set windows-shell := ["cmd.exe", "/C"]
export RUSTDOCFLAGS := "-D warnings"

[unix]
check: native msrv policy (package "--allow-dirty") reference

# The private process probes use getrusage and run on macOS and Linux.
[windows]
check: native msrv

native:
    cargo fmt --all -- --check
    cargo clippy --locked --all-targets -- -D warnings
    cargo doc --locked --no-deps
    cargo test --locked
    cargo build --locked --examples

msrv:
    cargo +1.91.0 check --locked --lib

[unix]
policy: notices
    # RUSTSEC-2026-0620: the locked 4.1.3 backend is safe on stable only.
    rustc --version | grep -E '^rustc [0-9]+[.][0-9]+[.][0-9]+ '
    cargo deny --locked --config deny.toml check advisories licenses sources
    cargo deny --locked --config deny.toml --manifest-path interop/peer/Cargo.toml check advisories licenses sources
    cargo deny --locked --config interop/bench/deny.toml --manifest-path interop/bench/Cargo.toml check advisories licenses sources
    rev=b24e19b9624049c269e689edeacee4e871884d81; test "$(grep '^source = "git+' interop/bench/Cargo.lock | sort -u)" = "source = \"git+https://github.com/spullara/tailcat-rs?rev=$rev#$rev\""

# Compare the shipped inventory with the normal/build graph, not test tools.
[unix]
notices:
    #!/usr/bin/env bash
    set -euo pipefail
    export LC_ALL=C
    mkdir -p target
    for triple in aarch64-apple-darwin x86_64-unknown-linux-gnu x86_64-pc-windows-msvc; do
        cargo tree --locked --edges normal,build --prefix none --target "$triple" --format '{p}|{l}'
    done | awk -F'|' '{split($1,p," "); if (p[1] == "tailcat-rust") next; sub(/^v/,"",p[2]); sub(/ \(\*\)$/,"",$2); print p[1], p[2] "  " $2}' | sort -u > target/dependency-licenses
    awk '/^===/ {exit} /^[^ ]+ [0-9]+\.[0-9]+\.[^ ]+  /' DEPENDENCY_LICENSES.txt | sort | diff -u - target/dependency-licenses

# Local checks inspect the working copy; the CI package job requires a clean checkout.
[unix]
package dirty="":
    #!/usr/bin/env bash
    set -euo pipefail
    cargo +1.91.0 metadata --locked --no-deps --format-version 1 |
        jq -e '[.packages[].targets[].kind[] | select(. == "lib" or . == "bin")] == ["lib"]'
    mkdir -p target
    files=target/package-files
    cargo package --list --locked {{ if dirty == "--allow-dirty" { "--allow-dirty" } else { "" } }} > "$files"
    for file in Cargo.toml src/lib.rs LICENSE THIRD_PARTY_NOTICES.md DEPENDENCY_LICENSES.txt README.md CHANGELOG.md examples/{client.rs,server.rs,common/mod.rs}; do
        grep -Fxq "$file" "$files" || { echo "Missing from package: $file" >&2; exit 1; }
    done
    if grep -Ev '^(\.cargo_vcs_info\.json|Cargo\.(toml(\.orig)?|lock)|LICENSE|THIRD_PARTY_NOTICES\.md|DEPENDENCY_LICENSES\.txt|README\.md|CHANGELOG\.md|src/.+\.rs|examples/(client\.rs|server\.rs|common/mod\.rs))$' "$files"; then
        exit 1
    fi

[unix]
reference:
    cd interop/go && test "$(go list -m github.com/tailscale/tailcat)" = 'github.com/tailscale/tailcat v0.8.0'
    cargo fmt --manifest-path interop/peer/Cargo.toml -- --check
    cargo fmt --manifest-path interop/bench/Cargo.toml -- --check
    cargo clippy --locked --target-dir target/interop --manifest-path interop/peer/Cargo.toml --all-targets -- -D warnings
    cargo clippy --locked --target-dir target/interop --manifest-path interop/bench/Cargo.toml --all-targets -- -D warnings
    cargo build --locked --target-dir target/interop --manifest-path interop/peer/Cargo.toml
    cd interop/go && go test -count=1 -timeout 5m -v ./...
