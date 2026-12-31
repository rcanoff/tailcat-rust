use anyhow::{Context, Result, ensure};
use std::{io, time::Duration};
use tailcat::{Address, Client, ClientConfig, Identity, PeerKey, Server, ServerConfig, UdpMode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn command() -> Result<String> {
    tokio::task::spawn_blocking(|| {
        let mut line = String::new();
        ensure!(io::stdin().read_line(&mut line)? > 0, "lost fixture");
        Ok(line)
    })
    .await?
}

pub async fn dial(port: u16) -> Result<()> {
    let identity = Identity::generate();
    println!(
        "{}",
        serde_json::to_string(&identity.public_key().to_bytes())?
    );
    for round in 0..2 {
        let mut config =
            ClientConfig::new(Address::parse(command().await?.trim())?).approve_embedded();
        config.identity = identity.clone();
        config.udp = UdpMode::Disabled;
        let client = Client::connect(config).await?;
        let mut stream = client.dial(port).await?;
        let request: Vec<_> = (0..8193).map(|i| (i * 37 + round) as u8).collect();
        stream.write_all(&request).await?;
        stream.shutdown().await?;
        let mut offset = 0;
        let mut buf = [0; 257];
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            ensure!(offset + n <= request.len(), "extra reply");
            for byte in &buf[..n] {
                ensure!(*byte == !request[offset], "reply mismatch");
                offset += 1;
            }
        }
        ensure!(offset == request.len(), "short reply");
        client.drain_tcp(Duration::from_secs(5)).await?;
        client.close().await?;
    }
    println!("{{\"ok\":true}}");
    Ok(())
}

pub async fn run(region: &str) -> Result<()> {
    let (port, region) = region.split_once(' ').context("missing service port")?;
    let server = Server::start(ServerConfig {
        region: Some(serde_json::from_str(region)?),
        udp: UdpMode::Disabled,
        ..Default::default()
    })
    .await?;
    let mut listener = server.listen(port.parse()?).await?;
    let public = server.public_key().to_bytes();
    println!("{}", serde_json::to_string(&public)?);
    println!("{}", server.address().encode());
    let mut line = command().await?;
    loop {
        let mut operations = 0;
        let (mode, key) = line.trim().split_once(' ').context("missing enrollment")?;
        let key = PeerKey::from_bytes(serde_json::from_str(key)?)?;
        if mode != "denied" {
            server.allow(key).await?;
        }
        println!("ready");
        let next = command();
        tokio::pin!(next);
        let mut held = None;
        line = loop {
            tokio::select! {
                biased;
                incoming = listener.accept() => {
                    let mut stream = incoming?;
                    ensure!(mode != "denied" && operations == 0 && stream.peer_key() == key, "unexpected stream");
                    if mode == "consumer-peer-first" {
                        stream.shutdown().await?;
                    }
                    let len = if mode == "binary" { 8193 } else { 5 };
                    let mut request = Vec::with_capacity(len + 1);
                    (&mut stream).take((len + 1) as u64).read_to_end(&mut request).await?;
                    ensure!(request.len() == len, "expected one complete request and EOF");
                    if mode == "binary" {
                        for (i, byte) in request.iter_mut().enumerate() {
                            ensure!(*byte == (i * 37 + (i >> 8)) as u8, "binary mismatch");
                            *byte = !*byte;
                        }
                    } else if mode.starts_with("consumer") {
                        ensure!(request == [0, 255, 17, 128, 42], "binary mismatch");
                        request.reverse();
                    } else {
                        ensure!(request == b"ping\n", "unexpected request");
                    }
                    operations += 1;
                    if mode == "consumer-peer-first" {
                        continue;
                    }
                    match mode {
                        "binary" | "consumer" | "consumer-close" | "consumer-abort" => stream.write_all(&request).await?,
                        "split" => {
                            stream.write_all(b"po").await?;
                            stream.flush().await?;
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            stream.write_all(b"ng\n").await?;
                        }
                        "truncated" | "interrupt" => stream.write_all(b"po").await?,
                        _ => stream.write_all(b"pong\n").await?,
                    }
                    if matches!(mode,"missing-eof" | "interrupt" | "cancel-read" | "consumer-close" | "consumer-abort") {
                        stream.flush().await?;
                        held = Some(stream);
                    } else { stream.shutdown().await?; }
                }
                result = &mut next => break result?,
            }
        };
        drop(held);
        println!("{operations}");
        if line.trim() == "verified" {
            break;
        }
    }
    server.close().await?;
    println!("{{\"ok\":true}}");
    Ok(())
}
