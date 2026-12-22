use crate::memory;
use crate::workload::{payload, usage};
use anyhow::{Context, Result, bail, ensure};
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};
use tailcat::{
    Address, Admission, Client, ClientConfig, Server, ServerConfig, Stream, TcpBufferSize, UdpMode,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// The Go driver owns the sequence of [request, response] lengths. Each
// client times from the start of the write through the final response byte.
pub(crate) async fn run(input: &str, client: bool) -> Result<()> {
    let (kib, input) = input.split_once(' ').context("missing TCP size")?;
    let tcp_buffer_size = match kib {
        "128" => TcpBufferSize::KiB128,
        "256" => TcpBufferSize::KiB256,
        "1024" => TcpBufferSize::MiB1,
        _ => bail!("invalid TCP size"),
    };
    let (work, input) = input
        .split_once(' ')
        .context("missing benchmark workload")?;
    let drain = Duration::from_secs(5);
    if client {
        let mut config = ClientConfig::new(Address::parse(input)?).approve_embedded();
        config.udp = UdpMode::Disabled;
        config.tcp_buffer_size = tcp_buffer_size;
        let client = Client::connect(config).await?;
        if work == "memory" {
            let before = usage()?.1;
            let mut streams = Vec::with_capacity(memory::STREAMS);
            for _ in 0..memory::STREAMS {
                streams.push(client.dial(1234).await?);
            }
            memory::measure(streams, tcp_buffer_size, true, before, client.status()).await?;
        } else {
            exchange(client.dial(1234).await?, work, true).await?;
        }
        client.drain_tcp(drain).await?;
        ensure!(client.status().await?.udp_port.is_none());
        client.close().await?;
    } else {
        let server = Server::start(ServerConfig {
            region: Some(serde_json::from_str(input)?),
            admission: Admission::Any,
            udp: UdpMode::Disabled,
            tcp_buffer_size,
            max_streams_per_peer: if work == "memory" {
                NonZeroUsize::new(memory::STREAMS)
            } else {
                None
            },
            ..Default::default()
        })
        .await?;
        let mut listener = server.listen(1234).await?;
        println!("{}", server.address().encode());
        if work == "memory" {
            let before = usage()?.1;
            let mut streams = Vec::with_capacity(memory::STREAMS);
            for _ in 0..memory::STREAMS {
                streams.push(listener.accept().await?);
            }
            memory::measure(streams, tcp_buffer_size, false, before, server.status()).await?;
        } else {
            exchange(listener.accept().await?, work, false).await?;
        }
        server.drain_tcp(drain).await?;
        ensure!(server.status().await?.udp_port.is_none());
        server.close().await?;
    }
    println!("{}", serde_json::json!({"ok":true}));
    Ok(())
}

async fn exchange(mut stream: Stream, work: &str, client: bool) -> Result<()> {
    let steps: Vec<[usize; 2]> = serde_json::from_str(work)?;
    let max = steps.iter().flatten().copied().max().context("empty run")?;
    ensure!(max <= 8 << 20 && max % 4 == 0 && !steps.iter().flatten().any(|&n| n == 0));
    let mut data = payload(53, max);
    let mut buf = vec![0; max];
    let mut elapsed = Vec::new();
    if client {
        elapsed.reserve_exact(steps.len());
    }
    for (i, &[up, down]) in steps.iter().enumerate() {
        data[0] = i as u8;
        if client {
            let start = Instant::now();
            stream.write_all(&data[..up]).await?;
            stream.read_exact(&mut buf[..down]).await?;
            elapsed.push(start.elapsed().as_nanos());
            ensure!(buf[..down] == data[..down], "corrupt response at step {i}");
        } else {
            stream.read_exact(&mut buf[..up]).await?;
            ensure!(buf[..up] == data[..up], "corrupt request at step {i}");
            let reply = if down <= up { &buf } else { &data };
            stream.write_all(&reply[..down]).await?;
        }
    }
    stream.shutdown().await?;
    ensure!(stream.read(&mut buf[..1]).await? == 0, "missing EOF");
    if client {
        println!("{}", serde_json::to_string(&elapsed)?);
    }
    Ok(())
}
