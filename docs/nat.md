# Connect two apps behind NAT

A home router may give each device a private address that the other peer cannot reach. Tailcat starts with outbound connections from both apps. You do not need a public IP address or a port-forwarding rule on either router.

## Check the network first

- Allow each endpoint to reach the configured DERP relay over TLS. If you use a map, it also needs to reach the trusted map URL.
- Give both sides compatible relay settings. With Swift, use an invitation containing a map region ID. For an explicit region in a JavaScript client, supply the matching trusted configuration separately.
- Allow outbound UDP if you want to try a direct path. A restricted network can keep the stream on a relay. Do not open an inbound TCP port to fix that.

## Test from different networks

1. Start a [Tailcat service](guide.md) on the first network and admit the test client's public key.
2. On the second network, [connect the client](client.md) with its private invitation. Dial the service's **virtual** port, not a router address.
3. Exchange a complete request and reply. Check the path only after authenticated traffic has passed. A relayed reply is still a working connection.

If the client connects but cannot dial, check the key, listener and available slots before changing firewall settings. See [troubleshooting](troubleshooting.md) and [direct connections and relay fallback](relays.md).
