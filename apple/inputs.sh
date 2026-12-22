#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# The release commit adds the ZIP checksum to Package.swift after signing.
# Hash the native inputs, not the commit or the Swift sources outside the ZIP.
git ls-files -z --cached --others --exclude-standard -- \
  Cargo.toml Cargo.lock rust-toolchain.toml src apple/build.sh apple/inputs.sh \
  ffi/Cargo.toml ffi/Cargo.lock ffi/build.rs ffi/include ffi/src \
  LICENSE THIRD_PARTY_NOTICES.md DEPENDENCY_LICENSES.txt ffi/BINDING_LICENSES.txt |
  xargs -0 shasum -a 256 | LC_ALL=C sort
