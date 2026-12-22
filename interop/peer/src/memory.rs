use crate::workload::{fill_payload, usage};
use anyhow::{Result, ensure};
use std::io;
use tailcat::{RuntimeStatus, Stream, TcpBufferSize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(crate) const STREAMS: usize = 32;
const CHUNK: usize = 64 * 1024;

// Keep the runtime driving TCP while the Go parent waits for both peers.
async fn wait_for(command: &'static str) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        ensure!(line.trim() == command, "memory probe lost synchronization");
        Ok(())
    })
    .await?
}

pub(crate) async fn measure(
    mut streams: Vec<Stream>,
    size: TcpBufferSize,
    client: bool,
    before: i64,
    status: impl Future<Output = tailcat::Result<RuntimeStatus>>,
) -> Result<()> {
    // Queue two TCP rings' worth per direction without any application reads.
    // Reuse a single block so the probe itself does not stage 32 payloads.
    let per_stream = 2 * size as usize;
    let tag = |index: usize, client: bool| index as u8 | (u8::from(client) << 7);
    let mut block = vec![0; CHUNK];
    for (index, stream) in streams.iter_mut().enumerate() {
        for offset in (0..per_stream).step_by(CHUNK) {
            fill_payload(&mut block, tag(index, client), offset);
            stream.write_all(&block).await?;
        }
    }
    println!("ready");
    wait_for("measure").await?;
    let status = status.await?;
    ensure!(status.active_tcp_connections == STREAMS && status.available_tcp_slots == 0);
    println!(
        "{}",
        serde_json::json!({
            "active": status.active_tcp_connections, "bytes": streams.len() * per_stream,
            "beforeKiB": before, "peakKiB": usage()?.1,
        })
    );
    wait_for("read").await?;
    let mut received = vec![0; CHUNK];
    for (index, stream) in streams.iter_mut().enumerate() {
        for offset in (0..per_stream).step_by(CHUNK) {
            stream.read_exact(&mut received).await?;
            fill_payload(&mut block, tag(index, !client), offset);
            ensure!(received == block, "wrong payload on stream {index}");
        }
    }
    // Don't start either peer's drain deadline while the other is still
    // reading. Close all writers before waiting for any individual FIN.
    println!("verified");
    wait_for("close").await?;
    for stream in &mut streams {
        stream.shutdown().await?;
    }
    for stream in &mut streams {
        ensure!(stream.read(&mut received[..1]).await? == 0, "missing EOF");
    }
    Ok(())
}
