# Direct connections and relay fallback

Tailcat starts through a DERP relay and can switch to a direct UDP path after authentication. Your app still reads and writes a TCP stream. It does not need to choose a new protocol when the route changes.

## Which path is in use?

| State | Meaning |
| --- | --- |
| Relayed | The relay passes encrypted WireGuard packets between the endpoints. It can observe connection metadata, not application contents. |
| Direct | The peers have authenticated a working UDP path. Direct connections expose network addresses to the other peer. |
| Recovering | A route or relay connection was lost. Traffic can return to a relay; an interrupted stream can still fail. |

Use a path snapshot to diagnose routing, not to decide whether a message arrived. A valid reply is stronger evidence than a direct-path indicator.

## When direct UDP is unavailable

Check outbound network policy and proxy settings. Restrictive NATs may prevent a direct path even when both sides can reach the internet. Relay-only connections are valid. To deliberately avoid direct probes, use `UdpMode::Disabled` in Rust or `udp: 'disabled'` in the JavaScript library.

## After a network change

Notify the transport after sleep or a route change. Keep deadlines on active operations and handle interrupted streams. The library does not replay requests. For Rust path policy and capacity limits, see [network and lifetime](rust.md#network-and-lifetime).
