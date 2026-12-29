use anyhow::{Context, Result, ensure};
use std::{io, time::Duration};
use tailcat::{PeerKey, Server, ServerConfig, UdpMode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn command() -> Result<String> {
    tokio::task::spawn_blocking(|| {
        let mut line = String::new();
        ensure!(io::stdin().read_line(&mut line)? > 0, "lost fixture");
        Ok(line)
    })
    .await?
}

pub async fn run(region: &str) -> Result<()> {
    let server = Server::start(ServerConfig {
        region: Some(serde_json::from_str(region)?),
        udp: UdpMode::Disabled,
        ..Default::default()
    })
    .await?;
    let mut listener = server.listen(4433).await?;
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
                    let mut request = Vec::with_capacity(6);
                    (&mut stream).take(6).read_to_end(&mut request).await?;
                    ensure!(request == b"ping\n", "expected one complete request and EOF");
                    operations += 1;
                    match mode {
                        "split" => {
                            stream.write_all(b"po").await?;
                            stream.flush().await?;
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            stream.write_all(b"ng\n").await?;
                        }
                        "truncated" | "interrupt" => stream.write_all(b"po").await?,
                        _ => stream.write_all(b"pong\n").await?,
                    }
                    if matches!(mode,"missing-eof" | "interrupt" | "cancel-read") {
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
