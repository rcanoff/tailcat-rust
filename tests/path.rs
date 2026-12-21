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
        client.close().await.unwrap();
        server.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn automatic_region_selection_respects_disabled_udp() {
    use tokio::net::{TcpListener, UdpSocket};
    let (mut region, _relay) = support::start_local_relay().await.unwrap();
    let trap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    region.nodes[0].stun_port = trap.local_addr().unwrap().port().into();
    region.nodes[0].ipv4 = "127.0.0.1".into();
    region.region_id = 1;
    region.nodes[0].region_id = 1;
    let mut second = region.clone();
    second.region_id = 2;
    second.nodes[0].region_id = 2;
    let body = serde_json::json!({"Regions":{"1":region,"2":second}}).to_string();
    let map = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/map", map.local_addr().unwrap());
    let serve = tokio::spawn(async move {
        let (mut conn, _) = map.accept().await.unwrap();
        let mut req = vec![0; 4096];
        let mut n = 0;
        while !req[..n].ends_with(b"\r\n\r\n") {
            let len = conn.read(&mut req[n..]).await.unwrap();
            assert_ne!(len, 0);
            n += len;
        }
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        conn.write_all(response.as_bytes()).await.unwrap();
    });
    let server = Server::start(ServerConfig {
        derp_map_url: Some(url),
        udp: UdpMode::Disabled,
        ..Default::default()
    })
    .await
    .unwrap();
    serve.await.unwrap();
    assert!(matches!(server.address().region_id(), Some(1 | 2)));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), trap.recv_from(&mut [0; 64]))
            .await
            .is_err(),
        "automatic selection probed despite disabled UDP"
    );
    server.close().await.unwrap();
}
