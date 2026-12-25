#!/usr/bin/env bash
# Test the candidate before the GitHub asset exists. No environment switch in
# the published Swift package can bypass the checksum or select a local binary.
set -euo pipefail
cd "$(dirname "$0")/.."
framework=${1:?expected a CTailcat.xcframework directory}
work=$(mktemp -d "${TMPDIR:-/tmp}/tailcat-package.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
git ls-files --cached --others --exclude-standard -z | tar -cf - --null -T - | tar -C "$work" -xf -
mkdir "$work/.binary"
cp -R "$framework" "$work/.binary/"
sed '/^    \.binaryTarget(name: "CTailcat",/c\
    .binaryTarget(name: "CTailcat", path: ".binary/CTailcat.xcframework"),\
    .executableTarget(name: "AppleProbe", dependencies: ["Tailcat"], path: "apple/Interop"),
' Package.swift > "$work/Package.swift"
(
  cd "$work"
  # Compile the app guide against the public API, not an internal import.
  awk '/^```swift$/ {code=1; next} /^```$/ {code=0} code' docs/ios.md > apple/Tests/TailcatTests/Guide.swift
  swift package dump-package | jq -e 'any(.targets[]; .name == "CTailcat" and .path == ".binary/CTailcat.xcframework")' >/dev/null
  swift test -Xswiftc -warnings-as-errors
  swift build --product AppleProbe -Xswiftc -warnings-as-errors
  for destination in 'generic/platform=iOS' 'generic/platform=iOS Simulator'; do
    xcodebuild -quiet -scheme Tailcat -destination "$destination" -derivedDataPath "$work/.derived" \
      CODE_SIGNING_ALLOWED=NO SWIFT_TREAT_WARNINGS_AS_ERRORS=YES build
  done
  if [[ -n ${2:-} ]]; then
    xcodebuild -quiet docbuild -scheme Tailcat -destination 'platform=macOS' -derivedDataPath "$work/.derived" \
      OTHER_DOCC_FLAGS='--transform-for-static-hosting --hosting-base-path tailcat-rust/swift'
    docs="$work/.derived/Build/Products/Debug/Tailcat.doccarchive"
    test -s "$docs/documentation/tailcat/index.html"
    test -s "$docs/data/documentation/tailcat.json"
    COPYFILE_DISABLE=1 tar --no-xattrs --uid 0 --gid 0 --uname root --gname root -czf "$2" -C "$docs" .
  fi
)
probe=$(swift build --package-path "$work" --show-bin-path)/AppleProbe
cd interop/go
TAILCAT_APPLE_PROBE="$probe" go test -v -count=1 -timeout 5m -run '^TestAppleClient$' .
