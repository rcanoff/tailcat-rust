use anyhow::{Result, bail, ensure};
use serde_json::json;
use std::{
    io,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use tailcat::{AcceptedConnection, Client, Server, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

static PARKS: AtomicUsize = AtomicUsize::new(0);
const SIZE: usize = 2 << 20;

fn main() -> Result<()> {
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .on_thread_park(|| {
            PARKS.fetch_add(1, Ordering::Relaxed);
        })
        .build()?
        .block_on(async {
            match std::env::var("TAILCAT_TEST_ROLE")?.as_str() {
                "server" => server(input.trim()).await,
                "client" => client(input.trim()).await,
                "fixture" => fixture(input.trim()),
                _ => bail!("unknown test role"),
            }
        })
}

fn fixture(input: &str) -> Result<()> {
    let Ok(info) = tailcat::parse_addr(input) else {
        println!("rejected");
        return Ok(());
    };
    let key = tailcat::PrivateKey([0x40; 32]);
    ensure!(info.server_public == key.public());
    ensure!(info.server_disco_public == Some(key.disco_public()));
    ensure!(key.public() != key.disco_public());
    println!("{}", info.addr()?);
    Ok(())
}

async fn server(input: &str) -> Result<()> {
    let server = Server::start(ServerConfig {
        region: Some(serde_json::from_str(input)?),
        ..Default::default()
    })
    .await?;
    let mut listener = server.listen("tcp", 1234).await?;
    println!("{}", server.tailcat_addr());
    let AcceptedConnection::Tcp(mut stream) = listener.accept().await? else {
        bail!("expected TCP")
    };
    receive(&mut stream, 53).await?;
    send(&mut stream, 167).await?;
    server.drain_tcp(Duration::from_secs(5)).await?;
    let direct = server
        .status()
        .await?
        .peers
        .iter()
        .any(|p| p.direct_endpoint.is_some());
    server.close().await;
    println!("{}", json!({"ok":true, "direct":direct}));
    Ok(())
}

async fn client(addr: &str) -> Result<()> {
    let client = Client::connect(addr, None, None).await?;
    let mut stream = client.dial_tcp_port(1234).await?;
    tokio::time::sleep(Duration::from_millis(250)).await;
    let start = usage()?.0;
    PARKS.store(0, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let parks = PARKS.load(Ordering::Relaxed);
    let cpu = usage()?.0 - start;
    send(&mut stream, 53).await?;
    receive(&mut stream, 167).await?;
    client.drain_tcp(Duration::from_secs(5)).await?;
    let direct = client
        .status()
        .await?
        .peers
        .iter()
        .any(|p| p.direct_endpoint.is_some());
    client.close().await;
    println!(
        "{}",
        json!({"ok":true, "direct":direct, "parks":parks, "CPUms":cpu, "PeakKiB":usage()?.1})
    );
    Ok(())
}

fn usage() -> io::Result<(f64, i64)> {
    let mut ru = std::mem::MaybeUninit::uninit();
    // SAFETY: getrusage initializes the complete output on success.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, ru.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let ru = unsafe { ru.assume_init() };
    let ms = |t: libc::timeval| t.tv_sec as f64 * 1000.0 + t.tv_usec as f64 / 1000.0;
    let unit = if cfg!(target_os = "macos") { 1024 } else { 1 };
    Ok((ms(ru.ru_utime) + ms(ru.ru_stime), ru.ru_maxrss / unit))
}

fn payload(seed: u8) -> Vec<u8> {
    let mut data = vec![0; SIZE];
    for (word, bytes) in data.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let [a, b, c, _] = ((word * 4) as u32).to_le_bytes();
        *bytes = [a, b, c, seed];
    }
    data
}

async fn send(stream: &mut DuplexStream, seed: u8) -> Result<()> {
    stream.write_all(&payload(seed)).await?;
    stream.shutdown().await?;
    Ok(())
}

async fn receive(stream: &mut DuplexStream, seed: u8) -> Result<()> {
    let mut data = Vec::with_capacity(SIZE + 1);
    stream.take(SIZE as u64 + 1).read_to_end(&mut data).await?;
    ensure!(data == payload(seed), "corrupt or truncated stream");
    Ok(())
}
