mod support;
use std::{io::ErrorKind, time::Duration};
use tailcat_rust::{
    Admission, Client, ClientConfig, Identity, Path, Server, ServerConfig, UdpMode,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    time::timeout,
};

fn server_config(region: tailcat_rust::Region) -> ServerConfig {
    ServerConfig {
        key: Some(Identity::generate()),
        preshared_key: Some([7; 32]),
        region: Some(region),
        udp: UdpMode::StunOnly,
        admission: Admission::Any,
        ..Default::default()
    }
}
fn client_config(server: &Server) -> ClientConfig {
    let mut config = ClientConfig::new(server.address()).approve_embedded();
    config.udp = UdpMode::StunOnly;
    config
}
async fn reuse(port: u16) {
    UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, port))
        .await
        .expect("endpoint still holds its UDP port");
}

#[tokio::test]
async fn wake_rebinds_both_endpoints_preserves_identity_and_does_not_replay() {
    timeout(Duration::from_secs(12), async {
        let (region, _relay) = support::start_local_relay().await.unwrap();
        let server = Server::start(server_config(region)).await.unwrap();
        let mut listener = server.listen(1234).await.unwrap();
        let client = Client::connect(client_config(&server)).await.unwrap();
        let mut a = client.dial(1234).await.unwrap();
        let mut b = listener.accept().await.unwrap();
        a.write_all(b"first").await.unwrap();
        let mut received = [0; 5];
        b.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"first");
        let old_c = client.status().await.unwrap().udp_port.unwrap();
        let old_s = server.status().await.unwrap().udp_port.unwrap();
        client.network_changed().await.unwrap();
        reuse(old_c).await;
        server.network_changed().await.unwrap();
        reuse(old_s).await;
        assert_eq!(client.path(server.public_key()), Some(Path::Relay));
        assert_eq!(server.path(client.public_key()), Some(Path::Relay));
        assert_eq!(a.peer_key(), server.public_key());
        assert_eq!(b.peer_key(), client.public_key());
        let c = client.status().await.unwrap().udp_port.unwrap();
        let s = server.status().await.unwrap().udp_port.unwrap();
        assert_ne!(old_c, c);
        assert_ne!(old_s, s);
        a.write_all(b"after").await.unwrap();
        b.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"after");
        b.write_all(b"reply").await.unwrap();
        a.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"reply");
        let _fresh = client.dial(1234).await.unwrap();
        assert_eq!(
            listener.accept().await.unwrap().peer_key(),
            client.public_key()
        );
        client.close().await.unwrap();
        reuse(c).await;
        server.close().await.unwrap();
        reuse(s).await;
        assert!(listener.accept().await.is_err());
        assert_eq!(
            b.read_u8().await.unwrap_err().kind(),
            ErrorKind::ConnectionAborted
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_fresh_dial_renegotiates_after_same_key_server_restart() {
    timeout(Duration::from_secs(15), async {
        let (region, _relay) = support::start_local_relay().await.unwrap();
        let config = server_config(region);
        let server = Server::start(config.clone()).await.unwrap();
        let mut listener = server.listen(1234).await.unwrap();
        let client = Client::connect(client_config(&server)).await.unwrap();
        let mut old = client.dial(1234).await.unwrap();
        let mut received = listener.accept().await.unwrap();
        old.write_u8(11).await.unwrap();
        assert_eq!(received.read_u8().await.unwrap(), 11);
        server.close().await.unwrap();
        let restarted = Server::start(config).await.unwrap();
        let mut listener = restarted.listen(1234).await.unwrap();
        let mut fresh = client.dial(1234).await.unwrap();
        let mut new_request = listener.accept().await.unwrap();
        fresh.write_u8(22).await.unwrap();
        assert_eq!(new_request.read_u8().await.unwrap(), 22);
        assert!(
            timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
        client.close().await.unwrap();
        restarted.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn outage_fails_a_blocked_stream_and_close_joins_during_backoff() {
    timeout(Duration::from_secs(9), async {
        let (region, relay) = support::start_local_relay().await.unwrap();
        let server = Server::start(server_config(region)).await.unwrap();
        let mut listener = server.listen(1234).await.unwrap();
        let mut config = client_config(&server);
        config.recovery_timeout = Some(Duration::from_millis(500));
        let client = Client::connect(config).await.unwrap();
        let mut reader = client.dial(1234).await.unwrap();
        let _idle = listener.accept().await.unwrap();
        relay.close();
        client.network_changed().await.unwrap();
        let port = client.status().await.unwrap().udp_port.unwrap();
        let error = timeout(Duration::from_secs(2), reader.read_u8())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        assert!(reader.write_u8(42).await.is_err());
        timeout(Duration::from_secs(2), client.close())
            .await
            .unwrap()
            .unwrap();
        reuse(port).await;
        let port = server.status().await.unwrap().udp_port.unwrap();
        drop(server);
        assert!(
            timeout(Duration::from_secs(2), listener.accept())
                .await
                .unwrap()
                .is_err()
        );
        reuse(port).await;
    })
    .await
    .unwrap();
}
