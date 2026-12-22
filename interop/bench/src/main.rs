//! Measure a fresh Rust client before dialing or with TCP open to the local Go peer.
use anyhow::{Result, bail, ensure};
use serde_json::json;
use std::{
    io,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};
use tailcat_rust::{Address, Client, ClientConfig, Stream};
#[path = "../../../src/stream/limits.rs"]
mod limits;
#[path = "../../peer/src/workload.rs"]
mod workload;

static WAKES: AtomicUsize = AtomicUsize::new(0);

struct Sample {
    elapsed: f64,
    cpu: f64,
    wakes: usize,
}

async fn sample(idle: Duration) -> Result<Sample> {
    tokio::time::sleep(idle.min(Duration::from_secs(2))).await;
    let start = Instant::now();
    let before = workload::usage()?.0;
    WAKES.store(0, Ordering::Relaxed);
    tokio::time::sleep(idle).await;
    let wakes = WAKES.load(Ordering::Relaxed);
    let cpu = workload::usage()?.0 - before;
    let elapsed = start.elapsed().as_secs_f64();
    Ok(Sample {
        elapsed,
        cpu,
        wakes,
    })
}

async fn exchange(mut stream: Stream) -> Result<()> {
    workload::send(&mut stream, 53).await?;
    workload::receive(&mut stream, 167).await
}

fn main() -> Result<()> {
    let mut addr = String::new();
    io::stdin().read_line(&mut addr)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        // Include I/O in this conservative upper bound on idle timer wakes.
        .on_thread_unpark(|| {
            WAKES.fetch_add(1, Ordering::Relaxed);
        })
        .build()?;
    runtime.block_on(run(addr.trim()))
}

async fn run(addr: &str) -> Result<()> {
    let role = std::env::var("TAILCAT_TEST_ROLE")?;
    let open_tcp = match role.as_str() {
        "rust-before-dial" => false,
        "rust-open-tcp" => true,
        _ => bail!("unknown probe role"),
    };
    let (addr, idle) = match addr.strip_prefix("short ") {
        Some(addr) => (addr, Duration::from_secs(1)),
        None => (addr, Duration::from_secs(60)),
    };
    let config = ClientConfig::new(Address::parse(addr)?).approve_embedded();
    let client = Client::connect(config).await?;
    let (s, stream) = if open_tcp {
        let stream = client.dial(1234).await?;
        (sample(idle).await?, stream)
    } else {
        let s = sample(idle).await?;
        (s, client.dial(1234).await?)
    };
    exchange(stream).await?;
    client.drain_tcp(Duration::from_secs(5)).await?;
    ensure!(
        client
            .status()
            .await?
            .peers
            .iter()
            .all(|p| p.direct_endpoint.is_none())
    );
    let start = Instant::now();
    client.close().await?;
    let close = start.elapsed();
    println!(
        "{}",
        json!({
            "role":role,"seconds":s.elapsed,"cpu":s.cpu/(s.elapsed*10.0),
            "wakes":s.wakes as f64/s.elapsed,"payload":limits::STREAM_BYTES,"peakKiB":workload::usage()?.1,
            "closeMs":close.as_secs_f64()*1000.0,"bytes":workload::SIZE
        })
    );
    println!("{}", json!({"ok":true}));
    Ok(())
}
