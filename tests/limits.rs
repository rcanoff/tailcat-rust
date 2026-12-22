mod support;

use std::{num::NonZeroUsize, time::Duration};
use support::start_local_relay;
use tailcat_rust::{
    Admission, Client, ClientConfig, Error, Server, ServerConfig, TcpBufferSize, UdpMode,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

#[tokio::test]
async fn transport_09_pending_and_active_share_capacity_without_blocking_another_peer() {
    check_backpressure(None, 3 * 1024 * 1024).await;
}

#[tokio::test]
async fn asymmetric_tcp_buffers_bound_writes_until_the_reader_resumes() {
    // Both 64 KiB application pipes plus the client's 256 KiB transmit
    // and server's 128 KiB receive rings can hold at most 512 KiB.
    // The actor fixture checks each actual ring size independently. Here
    // the public streams must stall without blocking a second peer.
    check_backpressure(
        Some((TcpBufferSize::KiB256, TcpBufferSize::KiB128)),
        512 * 1024 + 1,
    )
    .await;
}

async fn check_backpressure(sizes: Option<(TcpBufferSize, TcpBufferSize)>, bytes: u32) {
    timeout(Duration::from_secs(20), async {
        let (region, _relay) = start_local_relay().await.unwrap();
        let mut server_config = ServerConfig {
            region: Some(region),
            udp: UdpMode::Disabled,
            admission: Admission::Any,
            max_streams_per_peer: NonZeroUsize::new(32),
            ..Default::default()
        };
        if let Some((_, size)) = sizes {
            server_config.tcp_buffer_size = size;
        }
        let server = Server::start(server_config).await.unwrap();
        let mut listener = server.listen(1234).await.unwrap();
        let config = || {
            let mut cfg = ClientConfig::new(server.address()).approve_embedded();
            cfg.udp = UdpMode::Disabled;
            if let Some((size, _)) = sizes {
                cfg.tcp_buffer_size = size;
            }
            cfg
        };
        let (busy, other) =
            tokio::try_join!(Client::connect(config()), Client::connect(config())).unwrap();
        let mut healthy = other.dial(1234).await.unwrap();
        let mut remote = listener.accept().await.unwrap();
        let mut writer = busy.dial(1234).await.unwrap();
        let mut stalled = listener.accept().await.unwrap();
        let mut held = Vec::new();
        for _ in 2..31 {
            held.push((
                busy.dial(1234).await.unwrap(),
                listener.accept().await.unwrap(),
            ));
        }
        assert_eq!(server.status().await.unwrap().active_tcp_connections, 31);
        // Leave the 32nd connection on the accept queue. This is not a full
        // accept backlog; the next refusal must come from the endpoint budget.
        let mut queued = busy.dial(1234).await.unwrap();
        queued.write_u8(32).await.unwrap();
        assert!(matches!(
            busy.dial(1234).await,
            Err(Error::ConnectionRefused)
        ));
        assert_eq!(server.status().await.unwrap().active_tcp_connections, 32);
        let payload = (0..bytes)
            .map(|i| (i.wrapping_mul(65537) >> 16) as u8)
            .collect::<Vec<_>>();
        // Queue both rings' worth before testing the remaining write. The
        // application pipes can still hold part of this prefix.
        let (send, receive) = sizes.unwrap_or_default();
        let (fill, rest) = payload.split_at(send as usize + receive as usize);
        writer.write_all(fill).await.unwrap();
        let mut write = std::pin::pin!(writer.write_all(rest));
        // Keep polling the stalled writer while a separate authenticated peer
        // exchanges bytes in both directions. Neither the actor nor its queues
        // may wait for a slow application reader.
        tokio::select! {
            biased;
            result=&mut write=>panic!("stalled write unexpectedly finished: {result:?}"),
            _=async{
                healthy.write_u64(0x1020304050607080).await.unwrap();
                assert_eq!(remote.read_u64().await.unwrap(),0x1020304050607080);
                remote.write_u8(7).await.unwrap();
                assert_eq!(healthy.read_u8().await.unwrap(),7);
            }=>{}
        }
        let mut accepted = listener.accept().await.unwrap();
        assert_eq!(accepted.read_u8().await.unwrap(), 32);
        let mut received = vec![0; payload.len()];
        tokio::try_join!(write, stalled.read_exact(&mut received)).unwrap();
        assert!(received == payload, "backpressure lost or duplicated data");
        server.revoke(other.public_key()).await.unwrap();
        let _last = busy.dial(1234).await.unwrap();
        let _last_rx = listener.accept().await.unwrap();
        assert_eq!(busy.status().await.unwrap().active_tcp_connections, 32);
        assert!(matches!(busy.dial(1234).await, Err(Error::Capacity)));
        assert_eq!(server.status().await.unwrap().active_tcp_connections, 32);
        tokio::try_join!(busy.close(), other.close(), server.close()).unwrap();
    })
    .await
    .expect("saturated endpoint stopped making progress");
}
