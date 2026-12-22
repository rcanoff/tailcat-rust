#!/usr/bin/env bash
# Compares the root and binding license inventories with the normal and build
# dependencies of every published target.
set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")/.."
mkdir -p target
for triple in {aarch64,x86_64}-apple-darwin {aarch64,x86_64}-unknown-linux-gnu x86_64-pc-windows-msvc; do
    cargo tree --locked --edges normal,build --prefix none --target "$triple" --format '{p}|{l}'
done | awk -F'|' '{split($1,p," "); if (p[1] == "tailcat-node" || p[1] == "tailcat-rust") next; sub(/^v/,"",p[2]); sub(/ \(\*\)$/,"",$2); print p[1], p[2] "  " $2}' | sort -u > target/dependency-licenses
awk 'FNR == 1 {listed = 1} /^===/ {listed = 0} listed && /^[^ ]+ [0-9]+\.[0-9]+\.[^ ]+  /' \
    ../DEPENDENCY_LICENSES.txt BINDING_LICENSES.txt | sort | diff -u - target/dependency-licenses

# Cargo does not list the standard library, so a toolchain change needs a review.
rust=$(rustc --version | cut -d' ' -f2)
grep -Fq "Rust $rust standard library" BINDING_LICENSES.txt || {
    echo "BINDING_LICENSES.txt does not cover the Rust $rust standard library" >&2
    exit 1
}
