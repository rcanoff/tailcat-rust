# Security policy

## Report a vulnerability

[Open a private vulnerability report](https://github.com/rcanoff/tailcat-rust/security/advisories/new) for the maintainers. Do not post a public issue or pull request with details of an unpatched vulnerability.

Include the affected revision, platform, configuration, expected behavior, observed impact and a minimal example using disposable local identities. Remove invitations, secret keys, private network addresses, relay credentials and application data. Coordinate disclosure through the private report.

## Scope

Reports against the latest releases of `tailcat-rust` on crates.io and `tailcat-napi` on npm, or against the current `main` branch, are welcome. There are no separate maintenance branches. Report problems specific to the upstream Go implementation through [its own security policy](https://github.com/tailscale/tailcat/blob/v0.8.0/SECURITY.md).

Use trusted relays, treat invitations as secrets and verify public keys out of band. A relay registration is not proof of tunnel authentication. Keep the default preshared key and allowlist unless you understand the consequences: disabling the key with `Admission::Any` allows any new identity to connect. In `tailcat-napi` the key cannot be disabled, but `admission: 'any'` admits everyone who holds the invitation. The library authenticates streams, not application requests. Enforce permissions and application limits separately.
