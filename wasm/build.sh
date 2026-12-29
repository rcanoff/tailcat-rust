#!/bin/sh
set -eu
cd "$(dirname "$0")"
(cd .. && shasum -a 256 -c <<'SOURCES'
4c246337473d1796e5bf4ecec9ecd9cb8ef1257e2d15d647f48b7f8c16704d51  src/protocol.rs
7502341a926d7e4a2d8804ae7cac4ac6854d2d435bfb15a0bce45929dd57972a  src/derp.rs
59bb6dbdf1c101a13b2ca38b627b3fd2ef1bd7fac32e3bfe29044e144dcf520b  src/wire.rs
4ff6b48b31377d16d87593a04e097295ec049ccdb905b89ed37df0cf4c978bdb  src/runtime.rs
20d79a772105d444cf52b5d1a117b445073c4d971804a84ae7b10dd64ab89135  examples/common/mod.rs
SOURCES
)
[ "$(wasm-bindgen --version)" = 'wasm-bindgen 0.2.130' ]
: "${AR_wasm32_unknown_unknown:?set to isolated llvm-ar}"
export RUSTUP_TOOLCHAIN=1.100.1
sh prepare.sh
cargo=$(rustup which cargo --toolchain 1.100.1)
"$cargo" build --frozen --target-dir target/browser --release --target wasm32-unknown-unknown
wasm-bindgen --target web --out-dir target/site target/browser/wasm32-unknown-unknown/release/browser_check.wasm
cp adapter.js pairing.js index.html target/site/
