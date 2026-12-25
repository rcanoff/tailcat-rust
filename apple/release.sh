#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
repo=rcanoff/tailcat-rust
version=$(cargo metadata --locked --no-deps --format-version 1 --manifest-path ffi/Cargo.toml | jq -er '.packages[] | select(.name == "tailcat-ffi") | .version')
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Expected a stable version.' >&2; exit 1; }
tag="v$version"
archive=CTailcat.xcframework.zip
usage='Usage: bash apple/release.sh prepare | check <directory> | verify'
# The signed bytes must survive cargo clean and compiler-cache eviction.
dist="dist/$tag"
work=$(mktemp -d "${TMPDIR:-/tmp}/tailcat-release.XXXXXXXX")
candidate=$work
trap 'rm -rf "$work"' EXIT

check_manifest() {
  swift package dump-package | jq -e --arg url "https://github.com/$repo/releases/download/$tag/$archive" \
    --arg checksum "$1" 'any(.targets[]; .name == "CTailcat" and .url == $url and .checksum == $checksum)' >/dev/null ||
    { echo 'Package.swift does not pin this archive.' >&2; exit 1; }
}

case ${1:-} in
  prepare|pin)
    # Hosted preparation has already sealed the ZIP and discarded its keychain.
    if [[ $1 == prepare ]]; then bash apple/build.sh release "$tag"; fi
    # A concurrent prepare can replace dist/. Test one private copy.
    cp "$dist/$archive" "$dist/$archive.sha256" "$work/"
    ;;
  check)
    # release/create.sh publishes the files in this directory after they pass.
    candidate=${2:?"$usage"}
    ;;
  verify)
    [[ ${GITHUB_REF_NAME:?} == "$tag" ]] || { echo 'The Swift version and release tag differ.' >&2; exit 1; }
    gh release download "$tag" -R "$repo" --dir "$work" -p "$archive" -p "$archive.sha256"
    ;;
  *) echo "$usage" >&2; exit 2 ;;
esac

checksum=$(swift package compute-checksum "$candidate/$archive")
if [[ $1 == prepare || $1 == pin ]]; then
  sed -i '' -E "s/^let version = .*/let version = \"$version\"/; s/^let checksum = .*/let checksum = \"$checksum\"/" Package.swift
fi
check_manifest "$checksum"
printf '%s  %s\n' "$checksum" "$archive" | diff -u - "$candidate/$archive.sha256"
ditto -x -k "$candidate/$archive" "$work"
# Only the release team's Apple Distribution certificate, not any Apple developer.
requirement='anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.1] exists and certificate leaf[field.1.2.840.113635.100.6.1.4] exists and certificate leaf[subject.OU] = "ZGY97R7UU2"'
codesign --verify --strict -R="$requirement" "$work/CTailcat.xcframework"
bash apple/inputs.sh | diff -u - "$work/CTailcat.xcframework/Inputs.sha256" ||
  { echo 'The archive was built from other sources. Prepare a new Swift SDK PR or rerun `just apple-prepare` locally.' >&2; exit 1; }

# Only publication needs DocC. Build it in the same private checkout as the tests.
case $1 in
  prepare|pin) bash apple/test.sh "$work/CTailcat.xcframework" ;;
  check) bash apple/test.sh "$work/CTailcat.xcframework" "$candidate/Tailcat.doccarchive.tar.gz" ;;
esac
