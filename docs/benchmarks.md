# Relay benchmarks

How quickly can two apps exchange data through a relay? These measurements use a private DERP relay on the same Mac as both peers. They describe a **warm connection on loopback**, not direct UDP, a public relay or a typical Internet connection.

## Results

All 12 connections verified the payloads and end of stream. Each cell shows the median of three independent connections. Upload and download also show the full range in parentheses. Directions are relative to the client.

| Client → server | RTT (ms) | Upload (Mbps) | Download (Mbps) |
| --- | ---: | ---: | ---: |
| Rust → Rust | 0.3744 | 153.5 (146.8–153.8) | 154.6 (125.7–155.0) |
| Rust → Go | 0.5483 | 152.6 (101.9–153.0) | 18.59 (18.38–355.8) |
| Go → Rust | 0.3204 | 253.1 (18.83–262.7) | 155.7 (154.4–158.5) |
| Go → Go | 0.5156 | 333.9 (332.7–349.0) | 427.0 (398.4–617.1) |

Transfers from a Go sender to a Rust receiver varied considerably in both pairings. For example, the Rust client downloaded from the Go server at 355.8, 18.38 and 18.59 Mbps. Three samples show the spread but cannot establish its cause or predict sustained performance.

## Reproduce the sample

Measured on 2026-12-24 on an Apple M4 Mac mini (arm64, macOS 27.2.1), with Rust 1.100.1, Go 1.27.5 and Go Tailcat v0.8.0. Use a fresh checkout with Git, rustup, Go and a native C toolchain. The harness builds the Rust peer in release mode using its lockfile. No account, external relay or pairing credentials are needed.

```sh
git clone https://github.com/rcanoff/tailcat-rust.git
cd tailcat-rust
git switch --detach 0b14a6501be93591fe9f6b15f15c4d9fc3491bde
cd interop/go
TAILCAT_TCP_BUFFER_KIB=1024 go test -run '^$' \
  -bench '^BenchmarkRelayThroughput$/^rtt=0s$' -benchtime=1x -count=3 -timeout=3m .
```

Expect three result rows for each of `RustToRust`, `RustToGo`, `GoToRust` and `GoToGo`, followed by `PASS`. Check the row count: Go can exit successfully when a filter matches nothing. For each pairing, sort the three values of each metric separately and take the middle one. The other two values give the range.

## What the timer includes

- `rtt=0s` means no **added** delay. After one warm-up, `rtt-ms` is the median of nine 32-byte echoes per connection.
- Three sequential 128 KiB echoes precede the bulk transfers. `echo-Mbps` counts traffic in both directions and is separate from the table above.
- The client uploads 512 KiB and waits for a one-byte acknowledgment, then sends a one-byte request and downloads 512 KiB. Each rate counts only the bulk payload, divided by the time for that exchange. Setup and shutdown are excluded.
- Each Rust endpoint uses a 1 MiB TCP buffer per direction. The probe checks the relay byte count and verifies both peers finish.

See the [pinned benchmark source](https://github.com/rcanoff/tailcat-rust/blob/0b14a6501be93591fe9f6b15f15c4d9fc3491bde/interop/go/throughput_test.go) for the exact workload. For longer transfers, added latency, memory and idle CPU, see the [measurement guide](https://github.com/rcanoff/tailcat-rust/blob/0b14a6501be93591fe9f6b15f15c4d9fc3491bde/CONTRIBUTING.md#idle-cost-and-shutdown).
