mod support;
use std::{io::ErrorKind, time::Duration};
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
async fn revocation_frees_a_full_backlog_before_returning() {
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
