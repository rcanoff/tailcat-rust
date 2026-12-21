use crate::workload::{SIZE, payload};
use anyhow::{Context, Result, ensure};
use std::time::{Duration, Instant};
use tailcat::{Address, Admission, Client, ClientConfig, Server, ServerConfig, Stream, UdpMode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// The Go driver owns the sequence of [request, response] lengths. Each
// client times from the start of the write through the final response byte.
pub(crate) async fn run(input: &str, client: bool) -> Result<()> {
    let (steps, input) = input
        .split_once(' ')
        .context("missing benchmark workload")?;
    let steps: Vec<[usize; 2]> = serde_json::from_str(steps)?;
    let max = steps.iter().flatten().copied().max().context("empty run")?;
    ensure!(max <= SIZE && !steps.iter().flatten().any(|&n| n == 0));
    let drain = Duration::from_secs(5);
    if client {
        let mut config = ClientConfig::new(Address::parse(input)?).approve_embedded();
        config.udp = UdpMode::Disabled;
        let client = Client::connect(config).await?;
        exchange(client.dial(1234).await?, &steps, max, true).await?;
        client.drain_tcp(drain).await?;
        ensure!(client.status().await?.udp_port.is_none());
        client.close().await?;
    } else {
        let server = Server::start(ServerConfig {
            region: Some(serde_json::from_str(input)?),
            admission: Admission::Any,
            udp: UdpMode::Disabled,
            ..Default::default()
        })
        .await?;
        let mut listener = server.listen(1234).await?;
        println!("{}", server.address().encode());
        exchange(listener.accept().await?, &steps, max, false).await?;
        server.drain_tcp(drain).await?;
        ensure!(server.status().await?.udp_port.is_none());
        server.close().await?;
    }
    println!("{}", serde_json::json!({"ok":true}));
    Ok(())
}

async fn exchange(
    mut stream: Stream,
    steps: &[[usize; 2]],
    max: usize,
    client: bool,
) -> Result<()> {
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
