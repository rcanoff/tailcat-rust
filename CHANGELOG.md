# Changelog

## Unreleased — 0.1.0 candidate

First library-only release candidate, tested against Tailcat Go v0.8.0. No crate has been published by this release process.

- Open authenticated Tokio TCP streams with classic invitations. A server accepts no identities by default. Allow or revoke individual peer keys at runtime.
- Connect through TLS DERP, upgrade to a verified direct UDP path when possible, and return to the relay when it expires. Support an explicit HTTP CONNECT proxy and a WebSocket relay fallback.
- Use Tailcat-compatible STUN requests to discover public UDP endpoints and select a relay region.
- Bound connections and stream payload buffers. Cancel pending dials by dropping them, report network changes explicitly and await endpoint shutdown.
- Include a paired client and server example and distribution notices. There is no Go runtime, CLI, application protocol or background service.
