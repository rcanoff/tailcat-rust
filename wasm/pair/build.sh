#!/bin/sh
# Use the local proof's PATH and AR_wasm32_unknown_unknown (see wasm/README.md).
set -eu
cd "$(dirname "$0")/.."
: "${TAILCAT_BROWSER_BUNDLE:?Set TAILCAT_BROWSER_BUNDLE to the local SDK bundle}"
manifest=${TAILCAT_BROWSER_SHA256:-ede0c6b18a20117d8fb8981a3211b6a95370ae2b1211af2c18f68dfb8edee988}
(
  cd "$TAILCAT_BROWSER_BUNDLE"
  printf '%s  SHA256SUMS\n' "$manifest" | shasum -a 256 -c -
  shasum -a 256 -c SHA256SUMS
)
sh build.sh
mkdir -p target/pair/bundle target/demo-tools
cp "$TAILCAT_BROWSER_BUNDLE"/* target/pair/bundle/
cp target/site/browser_check.js target/site/browser_check_bg.wasm pair/index.html pair/style.css pair/app.js pair/transport.js pair/relays.js target/pair/
(
  cd target/demo-tools
  npm install --prefix . --ignore-scripts --no-save --no-audit --no-fund qrcode@1.5.4 dijkstrajs@1.0.3 playwright@1.62.1
  # Bundle the browser renderer locally. Keep both MIT notices with the code.
  bun build node_modules/qrcode/lib/browser.js --target=browser --outfile=../pair/qr.js \
    --banner="/*! qrcode 1.5.4 and dijkstrajs 1.0.3, bundled without source edits
$(cat node_modules/qrcode/license node_modules/dijkstrajs/LICENSE*)
*/"
)
(cd ../interop/go && go build -mod=readonly -o ../../wasm/target/browser-pair ./cmd/browser-pair)
