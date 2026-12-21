// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// Adapted from spullara/tailcat-rs b24e19b; see THIRD_PARTY_NOTICES.md.
use crate::{Error, Result, Stream};
use tokio::sync::mpsc;

/// A runtime port claim. Dropping it releases the claim; existing flows stay open.
pub struct Listener {
    pub(crate) port: u16,
    pub(crate) incoming: mpsc::Receiver<Stream>,
}
impl Listener {
    pub fn port(&self) -> u16 {
        self.port
    }
    pub async fn accept(&mut self) -> Result<Stream> {
        self.incoming.recv().await.ok_or(Error::Closed)
    }
}

#[cfg(test)]
mod listener_tests {
    use crate::{Admission, Client, ClientConfig, Server, ServerConfig, derp};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test]
    async fn tcp_listener_claim_releases_on_drop() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (region, _relay) = derp::start_local_relay().await.unwrap();
            let server = Server::start(ServerConfig {
                region: Some(region),
                admission: Admission::Any,
                ..Default::default()
            })
            .await
            .unwrap();
            let mut listener = server.listen(0).await.unwrap();
            let port = listener.port();
            let client = Client::connect(ClientConfig::new(server.address()).approve_embedded())
                .await
                .unwrap();
            let mut stream = client.dial(port).await.unwrap();
            let mut peer = listener.accept().await.unwrap();
            stream.write_all(b"hello").await.unwrap();
            let mut bytes = [0; 5];
            peer.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"hello");
            drop(listener);
            assert!(server.listen(port).await.is_ok());
            client.close().await;
            server.close().await;
        })
        .await
        .unwrap();
    }
    #[tokio::test]
    async fn wrong_psk_cannot_open_a_service() {
        let (region, _relay) = derp::start_local_relay().await.unwrap();
        let server = Server::start(ServerConfig {
            region: Some(region),
            admission: Admission::Any,
            ..Default::default()
        })
        .await
        .unwrap();
        let mut listener = server.listen(1234).await.unwrap();
        let mut address = server.address();
        address.0.preshared_key = Some([99; 32]);
        let client = Client::connect(ClientConfig::new(address).approve_embedded())
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(250), client.dial(1234))
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        client.close().await;
        server.close().await;
    }
}
