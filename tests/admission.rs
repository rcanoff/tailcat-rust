mod support;
use std::{io::ErrorKind, num::NonZeroUsize, time::Duration};
use tailcat_rust::{Admission, Client, ClientConfig, Identity, Server, ServerConfig, UdpMode};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

fn config(server: &Server, key: &Identity) -> ClientConfig {
    let mut config = ClientConfig::new(server.address()).approve_embedded();
    config.identity = key.clone();
    config.udp = UdpMode::Disabled;
    config
}

async fn exercise(admission: Admission) {
    let (region, _relay) = support::start_local_relay().await.unwrap();
    let server = Server::start(ServerConfig {
        region: Some(region),
        admission,
        udp: UdpMode::Disabled,
        ..Default::default()
    })
    .await
    .unwrap();
    let mut listener = server.listen(1234).await.unwrap();
    let alice = Identity::generate();
    let bob = Identity::generate();
    let key = alice.public_key();
    server.allow(key).await.unwrap();
    server.allow(bob.public_key()).await.unwrap();
    let a = Client::connect(config(&server, &alice)).await.unwrap();
    let b = Client::connect(config(&server, &bob)).await.unwrap();

    let mut sender = a.dial(1234).await.unwrap();
    let mut buffered = listener.accept().await.unwrap();
    sender.write_all(b"ab").await.unwrap();
    assert_eq!(buffered.read_u8().await.unwrap(), b'a');
    let _idle = a.dial(1234).await.unwrap();
    let blocked = listener.accept().await.unwrap();
    let (mut read, mut write) = tokio::io::split(blocked);
    let (read_started, read_pending) = tokio::sync::oneshot::channel();
    let reading = tokio::spawn(async move {
        let mut waiting = std::pin::pin!(read.read_u8());
        assert!(futures_util::poll!(&mut waiting).is_pending());
        read_started.send(()).unwrap();
        waiting.await.unwrap_err().kind()
    });
    let (write_started, write_pending) = tokio::sync::oneshot::channel();
    let writing = tokio::spawn(async move {
        // The remote reader is idle. More than the combined windows on both
        // endpoints cannot be accepted, even if the actor drains a pipe.
        let bytes = vec![42; 3 * 1024 * 1024];
        let mut waiting = std::pin::pin!(write.write_all(&bytes));
        assert!(futures_util::poll!(&mut waiting).is_pending());
        write_started.send(()).unwrap();
        waiting.await.unwrap_err().kind()
    });
    read_pending.await.unwrap();
    write_pending.await.unwrap();
    let mut survivor = b.dial(1234).await.unwrap();
    let mut established = listener.accept().await.unwrap();
    assert_eq!(established.peer_key(), bob.public_key());

    let _queued_a = a.dial(1234).await.unwrap();
    let mut queued_b = b.dial(1234).await.unwrap();
    queued_b.write_u8(42).await.unwrap();
    {
        let mut pending = std::pin::pin!(a.dial(1234));
        assert!(futures_util::poll!(&mut pending).is_pending());
        server.revoke(key).await.unwrap();
    }
    assert_eq!(server.path(key), None);
    for task in [reading, writing] {
        let kind = timeout(Duration::from_secs(1), task)
            .await
            .expect("blocked I/O not woken")
            .unwrap();
        assert_eq!(kind, ErrorKind::PermissionDenied);
    }
    assert_eq!(
        buffered.read_u8().await.unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(
        buffered.write_all(b"no").await.unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    let mut next = listener.accept().await.unwrap();
    assert_eq!(next.peer_key(), bob.public_key());
    assert_eq!(next.read_u8().await.unwrap(), 42);
    established.write_all(b"ok").await.unwrap();
    let mut reply = [0; 2];
    survivor.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ok");
    assert!(
        timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );

    a.close().await.unwrap();
    assert!(
        timeout(
            Duration::from_millis(350),
            Client::connect(config(&server, &alice))
        )
        .await
        .is_err()
    );
    server.allow(key).await.unwrap();
    let fresh = Client::connect(config(&server, &alice)).await.unwrap();
    let mut outgoing = fresh.dial(1234).await.unwrap();
    outgoing.write_u8(7).await.unwrap();
    let mut accepted = listener.accept().await.unwrap();
    assert_eq!(accepted.peer_key(), key);
    assert_eq!(accepted.read_u8().await.unwrap(), 7);
    assert_eq!(
        buffered.write_u8(1).await.unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    fresh.close().await.unwrap();
    b.close().await.unwrap();
    server.close().await.unwrap();
}

#[tokio::test]
async fn allowlist_revocation_invalidates_pending_queued_and_buffered_streams() {
    timeout(Duration::from_secs(12), exercise(Admission::default()))
        .await
        .unwrap();
}
#[tokio::test]
async fn allow_any_retains_explicit_denials_until_allowed_again() {
    timeout(Duration::from_secs(12), exercise(Admission::Any))
        .await
        .unwrap();
}

#[tokio::test]
async fn no_psk_discovery_still_authenticates_the_allowlisted_identity() {
    timeout(Duration::from_secs(12), async {
        let (region, _relay) = support::start_local_relay().await.unwrap();
        let identity = Identity::generate();
        let key = identity.public_key();
        let server = Server::start(ServerConfig {
            region: Some(region),
            admission: Admission::Only([key].into()),
            disable_preshared_key: true,
            udp: UdpMode::StunOnly,
            ..Default::default()
        })
        .await
        .unwrap();
        let encoded = server.address().encode();
        assert_eq!(
            tailcat_rust::Address::parse(&encoded).unwrap_err(),
            tailcat_rust::Error::PskRequired
        );
        let address = tailcat_rust::Address::parse_allowing_no_psk(&encoded).unwrap();
        let mut config = ClientConfig::new(address).approve_embedded();
        config.identity = identity;
        config.udp = UdpMode::StunOnly;
        let client = Client::connect(config).await.unwrap();
        assert!(
            server.status().await.unwrap().peers[0]
                .handshake_age
                .is_none()
        );
        client.disco_ping().await.unwrap();
        let status = server.status().await.unwrap();
        assert_eq!(status.active_tcp_connections, 0);
        assert!(status.peers[0].handshake_age.is_some());

        let mut listener = server.listen(0).await.unwrap();
        let mut stream = client.dial(listener.port()).await.unwrap();
        let mut accepted = listener.accept().await.unwrap();
        assert_eq!(accepted.peer_key(), key);
        stream.write_u8(42).await.unwrap();
        assert_eq!(accepted.read_u8().await.unwrap(), 42);
        tokio::try_join!(client.close(), server.close()).unwrap();
    })
    .await
    .expect("no-PSK pairing stalled");
}

#[tokio::test]
async fn default_peer_budget_reserves_capacity_for_others() {
    timeout(Duration::from_secs(12), async {
        let (region, _relay) = support::start_local_relay().await.unwrap();
        let server = Server::start(ServerConfig {
            region: Some(region),
            admission: Admission::Any,
            udp: UdpMode::Disabled,
            ..Default::default()
        })
        .await
        .unwrap();
        let mut listener = server.listen(3456).await.unwrap();
        let a = Client::connect(config(&server, &Identity::generate()))
            .await
            .unwrap();
        let b = Client::connect(config(&server, &Identity::generate()))
            .await
            .unwrap();

        // Leave all eight queued: the listener's 16-entry backlog still has room.
        let mut held = Vec::with_capacity(8);
        for n in 0..8 {
            let mut stream = a.dial(3456).await.unwrap();
            stream.write_u8(n).await.unwrap();
            held.push(stream);
        }
        assert!(matches!(
            a.dial(3456).await,
            Err(tailcat_rust::Error::ConnectionRefused)
        ));
        let mut healthy = b.dial(3456).await.unwrap();
        healthy.write_u8(42).await.unwrap();
        for n in 0..8 {
            let mut stream = listener.accept().await.unwrap();
            assert_eq!(stream.peer_key(), a.public_key());
            assert_eq!(stream.read_u8().await.unwrap(), n);
        }
        let mut remote = listener.accept().await.unwrap();
        assert_eq!(remote.peer_key(), b.public_key());
        assert_eq!(remote.read_u8().await.unwrap(), 42);
        remote.write_u8(7).await.unwrap();
        assert_eq!(healthy.read_u8().await.unwrap(), 7);
        tokio::try_join!(a.close(), b.close(), server.close()).unwrap();
    })
    .await
    .expect("default peer budget stalled the listener");
}

#[tokio::test]
async fn accepted_and_queued_streams_share_a_peer_budget_until_revocation() {
    timeout(Duration::from_secs(12), async {
        let (region, _relay) = support::start_local_relay().await.unwrap();
        let server = Server::start(ServerConfig {
            region: Some(region),
            admission: Admission::Any,
            udp: UdpMode::Disabled,
            max_streams_per_peer: NonZeroUsize::new(2),
            ..Default::default()
        })
        .await
        .unwrap();
        let mut listener = server.listen(3456).await.unwrap();
        let a = Client::connect(config(&server, &Identity::generate()))
            .await
            .unwrap();
        let b = Client::connect(config(&server, &Identity::generate()))
            .await
            .unwrap();
        let mut healthy = b.dial(3456).await.unwrap();
        let mut remote = listener.accept().await.unwrap();
        assert_eq!(remote.peer_key(), b.public_key());
        let _first = a.dial(3456).await.unwrap();
        let mut accepted = listener.accept().await.unwrap();
        assert_eq!(accepted.peer_key(), a.public_key());
        let _queued = a.dial(3456).await.unwrap();
        assert!(matches!(
            a.dial(3456).await,
            Err(tailcat_rust::Error::ConnectionRefused)
        ));
        let second = server.listen(0).await.unwrap();
        assert!(matches!(
            a.dial(second.port()).await,
            Err(tailcat_rust::Error::ConnectionRefused)
        ));
        let before = server.status().await.unwrap();
        let count = |key| {
            before
                .peers
                .iter()
                .find(|peer| peer.public_key == key)
                .unwrap()
                .tcp_streams
        };
        assert_eq!(count(a.public_key()), 2);
        assert_eq!(count(b.public_key()), 1);
        let mut queued_b = b.dial(3456).await.unwrap();
        queued_b.write_u8(42).await.unwrap();

        server.revoke(a.public_key()).await.unwrap();
        let after = server.status().await.unwrap();
        assert_eq!(after.available_tcp_slots, before.available_tcp_slots + 1);
        assert_eq!(after.peers.len(), 1);
        assert_eq!(after.peers[0].public_key, b.public_key());
        assert_eq!(after.peers[0].tcp_streams, 2);
        assert_eq!(
            accepted.read_u8().await.unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        let mut next = listener.accept().await.unwrap();
        assert_eq!(next.peer_key(), b.public_key());
        assert_eq!(next.read_u8().await.unwrap(), 42);
        remote.write_u8(7).await.unwrap();
        assert_eq!(healthy.read_u8().await.unwrap(), 7);
        tokio::try_join!(a.close(), b.close(), server.close()).unwrap();
    })
    .await
    .expect("revocation stalled the other peer");
}

#[tokio::test]
async fn completed_server_stream_holds_its_peer_slot_until_dropped() {
    timeout(Duration::from_secs(12), async {
        let (region, _relay) = support::start_local_relay().await.unwrap();
        let server = Server::start(ServerConfig {
            region: Some(region),
            admission: Admission::Any,
            udp: UdpMode::Disabled,
            max_streams_per_peer: NonZeroUsize::new(1),
            ..Default::default()
        })
        .await
        .unwrap();
        let mut listener = server.listen(3456).await.unwrap();
        let client = Client::connect(config(&server, &Identity::generate()))
            .await
            .unwrap();
        let mut outgoing = client.dial(3456).await.unwrap();
        let mut retained = listener.accept().await.unwrap();
        assert_eq!(retained.peer_key(), client.public_key());
        outgoing.shutdown().await.unwrap();
        assert_eq!(retained.read(&mut [0]).await.unwrap(), 0);
        retained.shutdown().await.unwrap();
        assert_eq!(outgoing.read(&mut [0]).await.unwrap(), 0);
        drop(outgoing);

        // Client EOF can precede the server receiving the final ACK.
        let held = loop {
            let status = server.status().await.unwrap();
            if status.active_tcp_connections == 0 {
                break status;
            }
            tokio::task::yield_now().await;
        };
        assert_eq!(held.peers[0].public_key, client.public_key());
        assert_eq!(held.peers[0].tcp_streams, 1);
        assert!(matches!(
            client.dial(3456).await,
            Err(tailcat_rust::Error::ConnectionRefused)
        ));

        drop(retained);
        let free = server.status().await.unwrap();
        assert_eq!(free.peers[0].tcp_streams, 0);
        assert_eq!(free.available_tcp_slots, held.available_tcp_slots + 1);
        let mut fresh = client.dial(3456).await.unwrap();
        let mut accepted = listener.accept().await.unwrap();
        assert_eq!(accepted.peer_key(), client.public_key());
        fresh.write_u8(42).await.unwrap();
        assert_eq!(accepted.read_u8().await.unwrap(), 42);
        tokio::try_join!(client.close(), server.close()).unwrap();
    })
    .await
    .expect("server stream shutdown or peer slot reuse stalled");
}

#[tokio::test]
async fn revocation_frees_a_full_backlog_before_returning() {
    timeout(Duration::from_secs(12), async {
        let (region, _relay) = support::start_local_relay().await.unwrap();
        let server = Server::start(ServerConfig {
            region: Some(region),
            admission: Admission::Any,
            udp: UdpMode::Disabled,
            max_streams_per_peer: NonZeroUsize::new(16),
            ..Default::default()
        })
        .await
        .unwrap();
        let mut listener = server.listen(3456).await.unwrap();
        let a = Client::connect(config(&server, &Identity::generate()))
            .await
            .unwrap();
        let b = Client::connect(config(&server, &Identity::generate()))
            .await
            .unwrap();
        let mut held = Vec::new();
        for _ in 0..16 {
            held.push(a.dial(3456).await.unwrap());
        }
        assert!(matches!(
            b.dial(3456).await,
            Err(tailcat_rust::Error::ConnectionRefused)
        ));
        server.revoke(a.public_key()).await.unwrap();
        let _good = b.dial(3456).await.unwrap();
        assert_eq!(listener.accept().await.unwrap().peer_key(), b.public_key());
        a.close().await.unwrap();
        b.close().await.unwrap();
        server.close().await.unwrap();
    })
    .await
    .unwrap();
}
