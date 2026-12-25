# Your first Tailcat connection

Use two terminals to exchange `ping` and `pong` with the Rust examples. You can run them on the same machine or on different networks. This checks pairing, an authenticated stream and a complete reply, not just whether a relay is reachable.

## Prepare the examples

Start with the [Rust prerequisites](installation.md#rust) and a checkout of [tailcat-rust](https://github.com/rcanoff/tailcat-rust). Build the examples before starting the pairing timer:

```sh
cargo build --locked --examples
```

Locate `client` and `server` under `target/debug/examples/`. Use two separate private working directories. You will need a trusted relay region or, if its terms permit your traffic, the default public map.

## Pair the processes

1. In the client directory, run `/path/to/target/debug/examples/client /trusted/region.json`. Send only the new `client.pub` file to the server's directory and verify who supplied those 32 public bytes.
2. In the server directory, run `/path/to/target/debug/examples/server /trusted/region.json`. It allows that client, listens on virtual port `4433` and writes `invitation.tc`. Transfer this file **privately** over an authenticated channel to the client's directory. Never paste the invitation into a terminal or a log.
3. Press Enter in the client within two minutes. After both sides exit, remove the private working directories.

Use one trusted DERP `Region` JSON object with a `Nodes` array on both machines, not a whole map. To use the public map instead, replace the region path with `--public-map` on **both** commands. On Windows, append `.exe` to the binary names and restrict access to the directories with ACLs.

## What success looks like

The client sends `ping` followed by a newline and closes its writing half. The server replies `pong` followed by a newline and closes its end. The client verifies the reply **and** EOF. A relay path is a valid result. If the exchange stalls, check the [pairing and network diagnostics](troubleshooting.md).
