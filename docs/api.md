# API documentation

Choose the reference for the library you installed. Rust, Swift and npm have independent release versions. Check the [release notes](https://github.com/rcanoff/tailcat-rust/releases) before using an API from the latest source.

## Rust

[Open the Rust API on docs.rs](https://docs.rs/tailcat-rust/latest/tailcat_rust/). Start with `ServerConfig` and `Admission` to listen, or `ClientConfig` and `Client` to dial. Both sides exchange data through `Stream` on Tokio.

[Embed the Rust library](rust.md#embed-the-library)

## Swift

[Open the Swift reference](https://rcanoff.github.io/tailcat-rust/swift/documentation/tailcat/). Use [TailcatClient](https://rcanoff.github.io/tailcat-rust/swift/documentation/tailcat/tailcatclient/) to connect and keep [TailcatTunnel](https://rcanoff.github.io/tailcat-rust/swift/documentation/tailcat/tailcattunnel/) alive while using its local port.

[Forward an authenticated service](ios.md#forward-one-service)

## Node.js and Bun

[Open the TypeScript reference](https://rcanoff.github.io/tailcat-rust/typescript/). Both runtimes use `tailcat-napi`. See [Client](https://rcanoff.github.io/tailcat-rust/typescript/classes/Client.html) for dialing and [Server](https://rcanoff.github.io/tailcat-rust/typescript/classes/Server.html) for admission and listeners.

[View the complete JavaScript example and error codes](javascript.md)
