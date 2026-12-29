#!/bin/sh
set -eu
cd "$(dirname "$0")"
archive="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f/boringtun-0.7.1.crate"
echo "15dd6a8a89cbe8997f37ca0cf035e6ea4d64cd2ecea4aed83ffb9f99f7126939  $archive" | shasum -a 256 -c -
mkdir -p target
tar -xzf "$archive" -C target
git apply --unidiff-zero --directory=target/boringtun-0.7.1 clock.patch
