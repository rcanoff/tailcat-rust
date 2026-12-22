#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
repo=rcanoff/tailcat-rust
version=$(cargo metadata --locked --no-deps --format-version 1 | jq -er '.packages[] | select(.name == "tailcat-rust") | .version')
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Expected a stable version.' >&2; exit 1; }
tag="v$version"
archive=CTailcat.xcframework.zip
# The signed bytes must survive cargo clean and compiler-cache eviction.
dist="dist/$tag"
work=$(mktemp -d "${TMPDIR:-/tmp}/tailcat-release.XXXXXXXX")
trap 'rm -rf "$work"' EXIT

check_manifest() {
  swift package dump-package | jq -e --arg url "https://github.com/$repo/releases/download/$tag/$archive" \
    --arg checksum "$1" 'any(.targets[]; .name == "CTailcat" and .url == $url and .checksum == $checksum)' >/dev/null
}

case ${1:-} in
  prepare)
    bash apple/build.sh release "$tag"
    ;;
  verify)
    [[ ${GITHUB_REF_NAME:?} == "$tag" ]] || { echo 'Crate and release tag differ.' >&2; exit 1; }
    gh release download "$tag" -R "$repo" --dir "$work" -p "$archive" -p "$archive.sha256"
    ;;
  publish)
    head=$(git rev-parse HEAD)
    [[ $(git branch --show-current) == main && -z $(git status --porcelain) ]] || { echo 'Release from clean main.' >&2; exit 1; }
    [[ $(gh api "repos/$repo/commits/main" --jq .sha) == "$head" ]] || { echo 'Local main is not current.' >&2; exit 1; }
    passed=$(gh run list -R "$repo" --workflow ci.yml --branch main --event push --commit "$head" \
      --status success --limit 1 --json headSha --jq '.[0].headSha')
    [[ $passed == "$head" ]] || { echo 'Wait for CI to pass on main.' >&2; exit 1; }
    tags=$(git ls-remote --tags "https://github.com/$repo.git" "refs/tags/$tag")
    [[ -z $tags ]] || { echo 'The tag already exists. Never replace a published asset.' >&2; exit 1; }
    ;;
  *) echo 'Usage: bash apple/release.sh prepare|publish|verify' >&2; exit 2 ;;
esac

if [[ $1 != verify ]]; then
  # A concurrent prepare can replace dist/. Test and publish one private copy.
  cp "$dist/$archive" "$dist/$archive.sha256" "$work/"
fi
checksum=$(swift package compute-checksum "$work/$archive")
if [[ $1 == prepare ]]; then
  sed -i '' -E "s/^let version = .*/let version = \"$version\"/; s/^let checksum = .*/let checksum = \"$checksum\"/" Package.swift
fi
check_manifest "$checksum"
printf '%s  %s\n' "$checksum" "$archive" | diff -u - "$work/$archive.sha256"
ditto -x -k "$work/$archive" "$work"
# Only the release team's Apple Distribution certificate, not any Apple developer.
requirement='anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.1] exists and certificate leaf[field.1.2.840.113635.100.6.1.4] exists and certificate leaf[subject.OU] = "ZGY97R7UU2"'
codesign --verify --strict -R="$requirement" "$work/CTailcat.xcframework"
bash apple/inputs.sh | diff -u - "$work/CTailcat.xcframework/Inputs.sha256"

if [[ $1 != verify ]]; then
  # Exercise the actual ZIP against the Swift sources in this checkout, including
  # any changes made between preparation and merge.
  bash apple/test.sh "$work/CTailcat.xcframework"
fi

if [[ $1 == publish ]]; then
  git diff --quiet "$head" -- Package.swift || { echo 'The SwiftPM pin changed during verification.' >&2; exit 1; }
  awk -v version="$version" '/^## / {if (printing) exit; printing = ($2 == version); next} printing {print}' CHANGELOG.md > "$work/notes"
  grep -q '^- ' "$work/notes" || { echo 'Missing changelog section.' >&2; exit 1; }
  # gh stages all assets on a draft before publishing the tag and release.
  gh release create "$tag" -R "$repo" --target "$head" --title "tailcat-rust $version" \
    --notes-file "$work/notes" "$work/$archive" "$work/$archive.sha256"
fi
