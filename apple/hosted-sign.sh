#!/usr/bin/env bash
# Only the seal step of the main-only signing job gets the certificate.
set -euo pipefail
[[ ${GITHUB_REPOSITORY:?} == rcanoff/tailcat-rust && ${GITHUB_REF:?} == refs/heads/main ]] ||
  { echo 'Signing requires the Tailcat main branch.' >&2; exit 2; }
[[ ${1:?missing tag} =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
  { echo 'Expected a stable Swift release tag.' >&2; exit 2; }
umask 077
work=$(mktemp -d "${RUNNER_TEMP:?}/swift-sign.XXXXXXXX")
keychain="$work/signing.keychain-db"
original=()
while IFS= read -r path; do original+=("$(xargs <<<"$path")"); done < <(security list-keychains -d user)
cleanup() {
  security list-keychains -d user -s "${original[@]}" || true
  security delete-keychain "$keychain" || true
  rm -rf "$work"
}
trap cleanup EXIT
password=$(uuidgen)
security create-keychain -p "$password" "$keychain"
security unlock-keychain -p "$password" "$keychain"
security list-keychains -d user -s "$keychain" "${original[@]}"
printf '%s' "${APPLE_CERTIFICATE:?}" | base64 -D > "$work/distribution.p12"
security import "$work/distribution.p12" -k "$keychain" -P "${APPLE_CERTIFICATE_PASSWORD:?}" -T /usr/bin/codesign -x
unset APPLE_CERTIFICATE APPLE_CERTIFICATE_PASSWORD
rm "$work/distribution.p12"
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$password" "$keychain" >/dev/null
identity=$(security find-identity -v -p codesigning "$keychain" | awk '/"Apple Distribution: .* \(ZGY97R7UU2\)"/ { print $2 }')
[[ $identity =~ ^[0-9A-F]{40}$ ]] || { echo 'Expected exactly one valid Tailcat distribution identity.' >&2; exit 1; }
TAILCAT_SIGNING_IDENTITY="$identity" bash apple/build.sh seal "$1"
