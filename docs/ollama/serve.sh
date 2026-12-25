#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
openssl="$(brew --prefix openssl@3)/bin/openssl"
read -r -p 'Verified iPhone public key (base64): ' phone
work=$(mktemp -d "${TMPDIR:-/tmp}/iphone-ollama.XXXXXXXX")
trap 'rm -rf "$work"' EXIT

# A new authority signs exactly one server and one client for this run.
(
  cd "$work"
  "$openssl" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
    -subj '/CN=Ollama pairing' -days 1 -keyout ca.key -out ca.pem \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' -addext 'keyUsage=critical,keyCertSign'
  "$openssl" x509 -in ca.pem -outform DER -out ca.der
  for role in server client; do
    "$openssl" req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
      -subj "/CN=$role" -keyout "$role.key" -out "$role.csr"
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%sAuth\n' "$role" > usage
    if [[ $role == server ]]; then echo 'subjectAltName=DNS:ollama.internal' >> usage; fi
    "$openssl" x509 -req -in "$role.csr" -CA ca.pem -CAkey ca.key -days 1 \
      -extfile usage -out "$role.pem"
  done
  rm ca.key
  # Prompt on the terminal, not in shell history or the process list.
  "$openssl" pkcs12 -export -in client.pem -inkey client.key -out client.p12
  rm client.key
)
node chat.mjs "$work" "$phone"
