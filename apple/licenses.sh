#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C
mkdir -p target
for triple in aarch64-apple-darwin x86_64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios; do
  cargo tree --manifest-path ffi/Cargo.toml --locked --edges normal,build --prefix none --target "$triple" --format '{p}|{l}'
done | awk -F'|' '{split($1,p," "); if (p[1] == "tailcat-rust" || p[1] == "tailcat-ffi") next; sub(/^v/,"",p[2]); sub(/ \(\*\)$/, "",$2); print p[1], p[2] "  " $2}' | sort -u > target/apple-licenses
comm -23 target/apple-licenses target/dependency-licenses > target/binding-licenses
awk '/^===/ {exit} /^[^ ]+ [0-9]+\.[0-9]+\.[^ ]+  /' ffi/BINDING_LICENSES.txt | sort | diff -u - target/binding-licenses
