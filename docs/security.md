# Security and authentication

Pairing answers **which peer is this?** Application authorization answers **what may this peer do?** Check both before allowing access to private data.

## Protect pairing information

| Item | How to handle it |
| --- | --- |
| Public key | Verify who supplied the 32 public bytes before enrollment. An attacker who replaces a key could take that device's place. |
| Private identity | Keep it in secure storage. Generate once for a device, then reuse it. Never send it to the other peer. |
| Invitation | Treat it like a password. It contains a preshared key. Deliver it confidentially to the intended peer and keep it out of logs, source and command lines. |
| Relay configuration | Get it from independently trusted configuration. An invitation alone must not decide which destinations to contact. |

## Authorize requests

Start with an empty allowlist. Add only verified keys. After accepting a stream, check the peer identity and the operation it requested. Limit message sizes, set deadlines and avoid logging payloads.

**Swift forwarding requires mutual TLS.** Other processes can reach a loopback listener. Verify both certificates, check the service's DNS name and authorize the app's client certificate at the remote service. See the [Swift example](ios.md#forward-one-service).

## Remove a device

Revoke the device's key on the server and invalidate its application permissions. Local revocation cuts off local streams. It does not recall data, undo completed requests or guarantee immediate notification to the other endpoint. If an invitation leaked, replace the preshared key and distribute new invitations to trusted peers.
