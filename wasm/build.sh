#!/bin/sh
set -eu
cd "$(dirname "$0")"
(cd .. && shasum -a 256 -c <<'SOURCES'
b2a44fbb077405be510843d86ce7f6827d8cc15ea30a89285fc91c646dd912d9  src/relay_map.rs
7502341a926d7e4a2d8804ae7cac4ac6854d2d435bfb15a0bce45929dd57972a  src/derp.rs
2350f34f86f00213c02051d2c052ceaac90dbc6f1af5a4818786487b8ed1b57f  src/wire.rs
4ff6b48b31377d16d87593a04e097295ec049ccdb905b89ed37df0cf4c978bdb  src/runtime.rs
20d79a772105d444cf52b5d1a117b445073c4d971804a84ae7b10dd64ab89135  examples/common/mod.rs
SOURCES
)
[ "$(wasm-bindgen --version)" = 'wasm-bindgen 0.2.130' ]
: "${AR_wasm32_unknown_unknown:?set to isolated llvm-ar}"
export RUSTUP_TOOLCHAIN=1.100.1
sh prepare.sh
cargo=$(rustup which cargo --toolchain 1.100.1)
build() {
    "$cargo" build --frozen --target-dir target/browser --release --target wasm32-unknown-unknown "$@"
}
module=target/browser/wasm32-unknown-unknown/release/tailcat_wasm.wasm
build
out=$(mktemp -d target/bundle.XXXXXX)
trap 'rm -rf "$out"' EXIT
mkdir "$out/generated"
wasm-bindgen --target web --no-typescript --out-name tailcat --out-dir "$out/generated" "$module"
mv "$out/generated/tailcat.js" "$out/generated/tailcat_bg.wasm" "$out/"
rm -rf "$out/generated"
cp index.mjs index.d.mts pairing.js regions.js errors.mjs NOTICE LLVM-NOTICE ../LICENSE ../THIRD_PARTY_NOTICES.md ../DEPENDENCY_LICENSES.txt "$out/"
{
    git rev-parse HEAD
    shasum -a 256 Cargo.toml Cargo.lock src/*.rs clock.patch prepare.sh build.sh index.mjs index.d.mts pairing.js regions.js errors.mjs
} > "$out/SOURCE"
(cd "$out" && shasum -a 256 * > SHA256SUMS)
rm -rf target/bundle
mv "$out" target/bundle

if [ "${1:-}" = proof ]; then
    build --features preflight
    wasm-bindgen --target web --out-name probe --out-dir target/site "$module"
fi
