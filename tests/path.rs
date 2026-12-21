mod support;
use std::time::Duration;
use tailcat_rust::{
    Admission, Client, ClientConfig, Identity, Path, Server, ServerConfig, UdpMode,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn relay_policy_keeps_known_peers_distinct_from_unknown_peers() {
    tokio::time::timeout(Duration::from_secs(8), async {
        let (region, _relay) = support::start_local_relay().await.unwrap();
        let server = Server::start(ServerConfig {
            region: Some(region),
            admission: Admission::Any,
            udp: UdpMode::Disabled,
            ..Default::default()
        })
        .await
        .unwrap();
        let mut listener = server.listen(1234).await.unwrap();
        let mut config = ClientConfig::new(server.address()).approve_embedded();
        config.udp = UdpMode::Disabled;
        let client = Client::connect(config).await.unwrap();
        let mut stream = client.dial(listener.port()).await.unwrap();
        let mut peer = listener.accept().await.unwrap();
        stream.write_all(b"relay").await.unwrap();
        let mut buf = [0; 5];
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"relay");
        assert_eq!(server.path(peer.peer_key()), Some(Path::Relay));
        assert_eq!(client.path(stream.peer_key()), Some(Path::Relay));
        let unknown = Identity::generate().public_key();
        assert_eq!(server.path(unknown), None);
        assert_eq!(client.path(unknown), None);
        client.close().await;
        server.close().await;
    })
    .await
    .unwrap();
}
