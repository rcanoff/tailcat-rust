# Find Tailcat documentation in Context7

Use the public Context7 library ID **`/rcanoff/tailcat-rust`** for the Rust crate, the Swift client and the Node.js and Bun package. The repository name includes Rust, but the documentation covers all four runtimes.

[Open the library in Context7](https://context7.com/rcanoff/tailcat-rust)

## Ask for a specific pairing

Give your coding agent the library ID, runtime on each side and the behavior you want to test. For example:

```text
Use Context7 library /rcanoff/tailcat-rust. How do I pair a Swift
client on iOS with a Node.js service? Show how to enroll the public
key, choose relay settings and require mutual TLS on the forward.
```

A compatible answer omits `region` on the JavaScript server and `relayMapURL` on the Swift client for the default public map. It explains why you must replace the invitation after a JavaScript server restart. Compare with the [pairing example](guide.md#how-do-i-pair-a-nodejs-or-bun-server-with-a-swift-client).

## Check the result

Compare any generated code with the installed package version. Ask for a complete request and reply, not just a successful connection. Never send real invitations or private keys in prompts. If your agent lacks Context7 access, give it the [Markdown documentation](machine-readable.md) instead.
