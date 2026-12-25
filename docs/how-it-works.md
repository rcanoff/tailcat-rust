# How Tailcat works

A Tailcat client opens a TCP stream to a virtual port inside another app. The transport handles peer authentication and routing. The application still decides what the bytes mean and what each peer may do.

```text
Client app  ── encrypted TCP via DERP relay ──  Server app
     └──── authenticated direct UDP path ──────┘
               when reachable
```

A relay introduces the peers and carries WireGuard packets. After authentication, peers can switch to direct UDP. If the route goes stale, traffic can return to the relay. Both sides need outbound access. Relay operators can see connection metadata.

For a sync worker, acknowledge each batch in your own protocol. For a remote desktop companion, authorize each requested operation against the enrolled identity. Revocation cuts off local streams, not completed operations.

## From pairing to a request

1. **Enroll a peer.** The client creates an identity and the service verifies its public key. The server allows that key, starts a listener and shares a private invitation.
2. **Find the service.** Both sides connect out to a relay. The invitation identifies the server and carries pairing information. Registering with the relay is not proof that a service will accept a stream.
3. **Dial a port.** The peer authenticates and the client opens a stream to a virtual TCP port. The service accepts the stream and can check the authenticated identity.
4. **Exchange messages.** Your application supplies framing, deadlines and replies. A stream may split or combine writes. End the writing half when the peer needs EOF before it can reply.

## Example: synchronizing changes

A sync worker can send a batch number, byte count and content. The other end checks the caller, validates the length, applies the batch once and returns the batch number. After a disconnect, the sender can ask which batch was committed instead of repeating an operation blindly.

Read about [peer admission and authorization](security.md) or [how the transport chooses a path](relays.md).
