#!/usr/bin/env bash
# Both profiles build the same five slices. Only release archives are signed.
set -euo pipefail
cd "$(dirname "$0")/.."
framework=CTailcat.xcframework
if [[ ${1:-} != check && ! ${2:-} =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo 'Expected a stable Swift release tag.' >&2
  exit 2
fi

seal() {
  local source=$1
  : "${TAILCAT_SIGNING_IDENTITY:?Set a distribution signing identity from the keychain}"
  [[ $TAILCAT_SIGNING_IDENTITY != - ]] || { echo 'Ad hoc signing is not a release signature.' >&2; exit 1; }
  codesign --sign "$TAILCAT_SIGNING_IDENTITY" --timestamp "$source/$framework"
  codesign --verify --strict "$source/$framework"
  (cd "$source" && ditto -c -k --keepParent --norsrc "$framework" "$framework.zip" && \
    shasum -a 256 "$framework.zip" > "$framework.zip.sha256")
}

case ${1:-} in
  check)
    profile=smoke
    output=target/apple/check ;;
  seal)
    seal "dist/${2:?missing release tag}"
    exit 0 ;;
  release|unsigned)
    if [[ $1 == release ]]; then
      : "${TAILCAT_SIGNING_IDENTITY:?Set a distribution signing identity from the local keychain}"
    fi
    profile=release
    output="dist/${2:?missing release tag}" ;;
  *) echo 'Usage: bash apple/build.sh check | release|unsigned|seal <tag>' >&2; exit 2 ;;
esac

export IPHONEOS_DEPLOYMENT_TARGET=16.0 MACOSX_DEPLOYMENT_TARGET=13.0
export CARGO_TARGET_DIR="$PWD/target/apple/cargo"
# Static libraries can retain assertion paths even without debug info.
root=$(pwd -P)
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$root=tailcat-rust"$'\x1f'"--remap-path-prefix=$HOME=~"
export CC_SHELL_ESCAPED_FLAGS=1
export CFLAGS="\"-ffile-prefix-map=$root=tailcat-rust\" \"-ffile-prefix-map=$HOME=~\""
cargo build --profile "$profile" --locked --manifest-path ffi/Cargo.toml \
  --target aarch64-apple-ios --target aarch64-apple-ios-sim --target x86_64-apple-ios \
  --target aarch64-apple-darwin --target x86_64-apple-darwin

mkdir -p "$output"
work=$(mktemp -d "$PWD/$output/work.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir "$work/ios" "$work/simulator" "$work/macos"
lib=$profile/libctailcat.a
cp "$CARGO_TARGET_DIR/aarch64-apple-ios/$lib" "$work/ios/libCTailcat.a"
xcrun lipo -create "$CARGO_TARGET_DIR/aarch64-apple-ios-sim/$lib" "$CARGO_TARGET_DIR/x86_64-apple-ios/$lib" \
  -output "$work/simulator/libCTailcat.a"
xcrun lipo -create "$CARGO_TARGET_DIR/aarch64-apple-darwin/$lib" "$CARGO_TARGET_DIR/x86_64-apple-darwin/$lib" \
  -output "$work/macos/libCTailcat.a"
xcodebuild -create-xcframework \
  -library "$work/ios/libCTailcat.a" -headers "$PWD/ffi/include" \
  -library "$work/simulator/libCTailcat.a" -headers "$PWD/ffi/include" \
  -library "$work/macos/libCTailcat.a" -headers "$PWD/ffi/include" \
  -output "$work/$framework"
mkdir "$work/$framework/Notices"
cp LICENSE THIRD_PARTY_NOTICES.md DEPENDENCY_LICENSES.txt ffi/BINDING_LICENSES.txt "$work/$framework/Notices/"
bash apple/inputs.sh > "$work/$framework/Inputs.sha256"
if [[ $1 == release ]]; then
  seal "$work"
  mv "$work/$framework.zip" "$work/$framework.zip.sha256" "$output/"
else
  rm -rf "${output:?}/$framework"
  mv "$work/$framework" "$output/"
fi
