// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// Adapted from spullara/tailcat-rs b24e19b; see THIRD_PARTY_NOTICES.md.
use super::*;

/// A runtime port claim. Dropping it releases the claim; existing flows stay open.
pub struct Listener {
    pub(super) port: u16,
    pub(super) incoming: mpsc::Receiver<DuplexStream>,
}
impl Listener {
    pub fn port(&self) -> u16 {
        self.port
    }
    pub async fn accept(&mut self) -> Result<DuplexStream> {
        self.incoming
            .recv()
            .await
            .ok_or_else(|| anyhow!("listener is closed"))
    }
}

#[cfg(test)]
mod listener_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test]
    async fn tcp_listener_claim_overrides_filter_and_releases() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (region, _relay) = derp::start_local_relay().await.unwrap();
            let server = Server::start(ServerConfig {
                region: Some(region),
                served_tcp_ports: Some(vec![]),
                ..Default::default()
            })
            .await
            .unwrap();
            let mut listener = server.listen("tcp", 0).await.unwrap();
            let port = listener.port();
            let client = Client::connect(&server.tailcat_addr(), None, None)
                .await
                .unwrap();
            let mut stream = client.dial_tcp_port(port).await.unwrap();
            let mut peer = listener.accept().await.unwrap();
            stream.write_all(b"hello").await.unwrap();
            let mut bytes = [0; 5];
            peer.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"hello");
            drop(listener);
            assert!(server.listen("tcp", port).await.is_ok());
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
            ..Default::default()
        })
        .await
        .unwrap();
        let mut listener = server.listen("tcp", 1234).await.unwrap();
        let mut address = protocol::parse_addr(&server.tailcat_addr()).unwrap();
        address.preshared_key = Some([99; 32]);
        let client = Client::connect(&address.addr().unwrap(), None, None)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(250), client.dial_tcp_port(1234))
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
