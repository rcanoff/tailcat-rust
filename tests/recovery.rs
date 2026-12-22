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
        preshared_key: Some([7; 32].into()),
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

// Only advertise loopback through real STUN. Holding replies across a wake
// makes the relay-only interval observable without racing a fresh UDP probe.
async fn gated_stun(
    region: &mut tailcat_rust::Region,
) -> (
    tokio::sync::watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    region.nodes[0].stun_port = socket.local_addr().unwrap().port().into();
    let (enable, mut enabled) = tokio::sync::watch::channel(true);
    let task = tokio::spawn(async move {
        let mut packet = [0; 512];
        loop {
            let (n, src) = socket.recv_from(&mut packet).await.unwrap();
            assert!(n >= 20);
            assert_eq!(n - 20, u16::from_be_bytes([packet[2], packet[3]]) as usize);
            if enabled.wait_for(|ready| *ready).await.is_err() {
                break;
            }
            let response = &mut packet[..32];
            response[..4].copy_from_slice(&[1, 1, 0, 12]);
            response[20..26].copy_from_slice(&[0, 32, 0, 8, 0, 1]);
            response[26..28].copy_from_slice(&(src.port() ^ 0x2112).to_be_bytes());
            response[28..].copy_from_slice(&(0x7f000001u32 ^ 0x2112a442).to_be_bytes());
            socket.send_to(response, src).await.unwrap();
        }
    });
    (enable, task)
}
async fn direct(client: &Client, server: &Server, client_port: u16, server_port: u16) {
    loop {
        if matches!(client.path(server.public_key()),Some(Path::Direct(addr)) if addr.port()==server_port)
            && matches!(server.path(client.public_key()),Some(Path::Direct(addr)) if addr.port()==client_port)
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn wake_rebinds_both_endpoints_preserves_identity_and_does_not_replay() {
    timeout(Duration::from_secs(20), async {
        let (mut region, _relay) = support::start_local_relay().await.unwrap();
        let (enable, stun) = gated_stun(&mut region).await;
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
        direct(&client, &server, old_c, old_s).await;
        enable.send(false).unwrap();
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
        enable.send(true).unwrap();
        direct(&client, &server, c, s).await;
        stun.abort();
        let _fresh = client.dial(1234).await.unwrap();
        assert_eq!(
            listener.accept().await.unwrap().peer_key(),
            client.public_key()
        );
        client.close().await.unwrap();
        reuse(c).await;
        assert_eq!(
            a.read_u8().await.unwrap_err().kind(),
            ErrorKind::ConnectionAborted
        );
        assert_eq!(
            b.read_u8().await.unwrap_err().kind(),
            ErrorKind::ConnectionReset
        );
        server.close().await.unwrap();
        reuse(s).await;
        assert!(listener.accept().await.is_err());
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
async fn retiring_an_endpoint_releases_the_peers_only_slot() {
    timeout(Duration::from_secs(10), async {
        let (region, _relay) = support::start_local_relay().await.unwrap();
        let server = Server::start(ServerConfig {
            udp: UdpMode::Disabled,
            max_streams_per_peer: std::num::NonZeroUsize::new(1),
            ..server_config(region)
        })
        .await
        .unwrap();
        let mut listener = server.listen(1234).await.unwrap();
        let identity = Identity::generate();
        for join in [false, true, false] {
            let mut config = client_config(&server);
            config.udp = UdpMode::Disabled;
            config.identity = identity.clone();
            let client = Client::connect(config).await.unwrap();
            let mut request = client.dial(1234).await.unwrap();
            let mut service = listener.accept().await.unwrap();
            service.write_u8(42).await.unwrap();
            assert_eq!(request.read_u8().await.unwrap(), 42);
            // A keep-alive service is waiting for the next request. There
            // is no writer left to close the stream after the endpoint exits.
            if join {
                client.close().await.unwrap();
            } else {
                drop(client);
            }
            let result = timeout(Duration::from_secs(2), service.read(&mut [0]))
                .await
                .expect("service was left waiting for a dead client");
            assert_eq!(result.unwrap_err().kind(), ErrorKind::ConnectionReset);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn restarting_a_client_does_not_collide_with_its_old_live_flow() {
    timeout(Duration::from_secs(10), async {
        let (region, _relay) = support::start_local_relay().await.unwrap();
        let server = Server::start(server_config(region)).await.unwrap();
        let mut listener = server.listen(1234).await.unwrap();
        let config = client_config(&server);
        let identity = config.identity.clone();
        let client = Client::connect(config).await.unwrap();
        let _old = client.dial(1234).await.unwrap();
        let previous = listener.accept().await.unwrap();
        client.close().await.unwrap();
        let mut config = client_config(&server);
        config.identity = identity;
        let client = Client::connect(config).await.unwrap();
        let mut fresh = client.dial(1234).await.unwrap();
        let mut request = listener.accept().await.unwrap();
        assert_eq!(request.peer_key(), previous.peer_key());
        fresh.write_u8(42).await.unwrap();
        assert_eq!(request.read_u8().await.unwrap(), 42);
        client.close().await.unwrap();
        server.close().await.unwrap();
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
