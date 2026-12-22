// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// Adapted from spullara/tailcat-rs b24e19b; see THIRD_PARTY_NOTICES.md.
use crate::{Error, Result, Stream};
use std::{
    future::poll_fn,
    sync::{Arc, Mutex, Weak},
};
use tokio::sync::mpsc;

type Incoming = Mutex<mpsc::Receiver<Stream>>;

pub(crate) struct Queue {
    pub(crate) tx: mpsc::Sender<Stream>,
    incoming: Weak<Incoming>,
}
impl Queue {
    pub(crate) fn listen(port: u16, capacity: usize) -> (Self, Listener) {
        let (tx, rx) = mpsc::channel(capacity);
        let incoming = Arc::new(Mutex::new(rx));
        (
            Self {
                tx,
                incoming: Arc::downgrade(&incoming),
            },
            Listener { port, incoming },
        )
    }
    pub(crate) fn discard_invalid(&self) {
        let Some(incoming) = self.incoming.upgrade() else {
            return;
        };
        let mut rx = incoming.lock().unwrap();
        // This actor is the only sender. Rotate the bounded queue once,
        // retaining FIFO order and leaving half-open reservations untouched.
        for _ in 0..rx.len() {
            let stream = rx.try_recv().expect("queued connection");
            if stream.is_open() {
                self.tx.try_send(stream).expect("just released a slot");
            }
        }
    }
}

/// A runtime port claim. Dropping it releases the claim; existing flows stay open.
pub struct Listener {
    port: u16,
    incoming: Arc<Incoming>,
}
impl Listener {
    /// The assigned virtual TCP port, including the result of automatic selection.
    pub fn port(&self) -> u16 {
        self.port
    }
    /// Wait for the next established stream, or return [Error::Closed] on shutdown.
    /// Check the stream's peer key before authorizing application requests.
    pub async fn accept(&mut self) -> Result<Stream> {
        poll_fn(|cx| self.incoming.lock().unwrap().poll_recv(cx))
            .await
            .ok_or(Error::Closed)
    }
    #[cfg(test)]
    pub(crate) fn try_accept(&mut self) -> Option<Stream> {
        self.incoming.lock().unwrap().try_recv().ok()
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
            client.close().await.unwrap();
            server.close().await.unwrap();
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
        address.0.preshared_key = Some([99; 32].into());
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
        assert_eq!(server.path(client.public_key()), Some(crate::Path::Relay));
        assert_eq!(client.path(server.public_key()), Some(crate::Path::Relay));
        client.close().await.unwrap();
        server.close().await.unwrap();
    }
}
