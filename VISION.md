# Vision for tailcat-rust

A Rust developer should be able to connect two applications across networks and get an authenticated, encrypted byte stream. Neither user should need to install a VPN, open an inbound port, or create an account.

**Match Tailcat on the wire. Design the API for Rust.**

## What Rust-first means

- **Fit into the host application.** Use the caller’s Tokio runtime and expose ordinary `AsyncRead` and `AsyncWrite` streams. The application controls startup, cancellation, and shutdown. It should not need a Go runtime or a separate daemon.
- **Prove compatibility in both directions.** Test Rust clients against Go Tailcat servers and Go clients against Rust servers. When the Go API and Rust idioms differ, preserve what the peer observes and choose the clearer Rust interface. Document which protocol features and upstream versions we support.
- **Make trust explicit.** Admit no peers by default. Give the application the authenticated identity behind each accepted stream and a way to revoke access. A discovery reply alone does not establish a trusted stream.
- **Stay small enough to leave running.** Bound memory and background work. Measure idle cost, behavior under load, and recovery after a network change. Give callers actionable errors rather than silently replaying their requests.

## Where the library stops

The library handles discovery, connection establishment, and transport. It uses relays to introduce peers and carry encrypted traffic when a direct UDP path is unavailable. Applications can use existing relay infrastructure without running their own backend. A direct connection is a preference, not a guarantee.

The application owns pairing, secret storage, and permissions for individual operations. For example, tailcat-rust can tell ABridge which peer opened a stream and close that peer’s connections. Only ABridge can decide whether that peer may read a calendar or create an event.

## How we choose features

We implement Tailcat features selectively. **Wire compatibility is required for the features we support. Full feature parity with Go Tailcat is not a goal.**

When upstream changes, first check whether existing Rust and Go peers can still communicate. Add a new capability when it solves a shared problem for Rust applications, not simply because upstream shipped it. Show how to verify interoperability and what the feature costs an idle application.

For example, a relay fallback that keeps streams usable on more networks belongs in the library. A port-forwarding command belongs in a tool built on top of it.

See the [README](README.md) for what works today and the [contributor guide](CONTRIBUTING.md) for how we verify it.
