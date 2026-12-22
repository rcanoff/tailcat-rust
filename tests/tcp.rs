mod support;

use std::time::Duration;
use support::start_local_relay;
use tailcat_rust::{Admission, Client, ClientConfig, Error, Identity, Server, ServerConfig};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

fn client_config(server: &Server) -> ClientConfig {
    let mut config = ClientConfig::new(server.address()).approve_embedded();
    config.udp = tailcat_rust::UdpMode::Disabled;
    config
}

#[tokio::test]
async fn empty_admission_is_not_allow_any() {
    let (region, _relay) = start_local_relay().await.unwrap();
    let server = Server::start(ServerConfig {
        region: Some(region),
        udp: tailcat_rust::UdpMode::Disabled,
        ..Default::default()
    })
    .await
    .unwrap();
    let mut listener = server.listen(9174).await.unwrap();
    assert!(
        timeout(
            Duration::from_millis(400),
            Client::connect(client_config(&server))
        )
        .await
        .is_err()
    );
    assert!(server.status().await.unwrap().peers.is_empty());
    assert!(
        timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn concurrent_streams_keep_the_authenticated_identity_after_listener_reuse() {
    timeout(Duration::from_secs(8), async {
        let (region, _relay) = start_local_relay().await.unwrap();
        let a = Identity::generate();
        let b = Identity::generate();
        let server = Server::start(ServerConfig {
            region: Some(region),
            udp: tailcat_rust::UdpMode::Disabled,
            admission: Admission::Only([a.public_key(), b.public_key()].into()),
            ..Default::default()
        })
        .await
        .unwrap();
        let mut listener = server.listen(0).await.unwrap();
        let port = listener.port();
        assert_ne!(port, 0);
        assert!(matches!(server.listen(port).await, Err(Error::PortInUse)));
        let mut first = client_config(&server);
        let mut second = client_config(&server);
        first.identity = a;
        second.identity = b;
        let (first, second) =
            tokio::try_join!(Client::connect(first), Client::connect(second)).unwrap();
        let (mut a, mut b) = tokio::try_join!(first.dial(port), second.dial(port)).unwrap();
        assert_eq!(a.peer_key(), server.public_key());
        assert_eq!(b.peer_key(), server.public_key());
        let mut left = listener.accept().await.unwrap();
        let mut right = listener.accept().await.unwrap();
        if left.peer_key() != first.public_key() {
            std::mem::swap(&mut left, &mut right);
        }
        assert_eq!(left.peer_key(), first.public_key());
        assert_eq!(right.peer_key(), second.public_key());
        drop(listener);
        let mut replacement = server.listen(port).await.unwrap();
        a.write_all(b"X").await.unwrap();
        b.write_all(b"Y").await.unwrap();
        a.shutdown().await.unwrap();
        assert_eq!(left.read_u8().await.unwrap(), b'X');
        assert_eq!(left.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(right.read_u8().await.unwrap(), b'Y');
        left.write_u8(42).await.unwrap();
        assert_eq!(a.read_u8().await.unwrap(), 42);
        let mut fresh = first.dial(port).await.unwrap();
        fresh.write_u8(19).await.unwrap();
        assert_eq!(
            replacement.accept().await.unwrap().read_u8().await.unwrap(),
            19
        );
    })
    .await
    .expect("concurrent streams stalled");
}

#[tokio::test]
async fn cancel_and_refuse_before_filling_the_accept_queue() {
    timeout(Duration::from_secs(8), async {
        let (region, _relay) = start_local_relay().await.unwrap();
        let server = Server::start(ServerConfig {
            region: Some(region),
            udp: tailcat_rust::UdpMode::Disabled,
            admission: Admission::Any,
            max_streams_per_peer: std::num::NonZeroUsize::new(32),
            ..Default::default()
        })
        .await
        .unwrap();
        let mut listener = server.listen(1234).await.unwrap();
        let client = Client::connect(client_config(&server)).await.unwrap();
        {
            let mut dial = std::pin::pin!(client.dial(1234));
            assert!(futures_util::poll!(&mut dial).is_pending());
        }
        assert_eq!(client.status().await.unwrap().active_tcp_connections, 0);
        assert!(
            timeout(Duration::from_millis(80), listener.accept())
                .await
                .is_err()
        );
        assert!(matches!(
            client.dial(9876).await,
            Err(Error::ConnectionRefused)
        ));
        let mut streams = Vec::new();
        for n in 0..16u8 {
            let mut stream = client.dial(1234).await.unwrap();
            stream.write_u8(n).await.unwrap();
            streams.push(stream);
        }
        assert!(matches!(
            client.dial(1234).await,
            Err(Error::ConnectionRefused)
        ));
        for n in 0..16u8 {
            let mut stream = listener.accept().await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), n);
        }
        let last = client.dial(1234).await.unwrap();
        assert_eq!(last.peer_key(), server.public_key());
        assert_eq!(
            listener.accept().await.unwrap().peer_key(),
            client.public_key()
        );
    })
    .await
    .expect("refusal must not wait for a dial timeout");
}
