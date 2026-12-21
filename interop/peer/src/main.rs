use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::{
    io,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use tailcat::{
    Address, Admission, Client, ClientConfig, Error, Identity, Server, ServerConfig, Stream,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static PARKS: AtomicUsize = AtomicUsize::new(0);
static BLOCKING_THREADS: AtomicUsize = AtomicUsize::new(0);
const SIZE: usize = 2 << 20;

fn main() -> Result<()> {
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .on_thread_start(|| {
            BLOCKING_THREADS.fetch_add(1, Ordering::Relaxed);
        })
        .on_thread_park(|| {
            PARKS.fetch_add(1, Ordering::Relaxed);
        })
        .build()?
        .block_on(async {
            match std::env::var("TAILCAT_TEST_ROLE")?.as_str() {
                role @ ("path-server" | "path-client") => {
                    if role == "path-server" {
                        let server = Server::start(ServerConfig {
                            region: Some(serde_json::from_str(input.trim())?),
                            admission: Admission::Any,
                            udp: tailcat::UdpMode::StunOnly,
                            ..Default::default()
                        })
                        .await?;
                        let mut listener = server.listen(1234).await?;
                        println!("{}", server.address().encode());
                        path_exchange(listener.accept().await?, |key| server.path(key)).await?;
                        server.drain_tcp(Duration::from_secs(5)).await?;
                        server.close().await?;
                    } else {
                        let mut config =
                            ClientConfig::new(Address::parse(input.trim())?).approve_embedded();
                        config.udp = tailcat::UdpMode::StunOnly;
                        let client = Client::connect(config).await?;
                        path_exchange(client.dial(1234).await?, |key| client.path(key)).await?;
                        client.drain_tcp(Duration::from_secs(5)).await?;
                        client.close().await?;
                    }
                    println!("{}", json!({"ok":true}));
                    Ok(())
                }
                "server" => server(input.trim(), None).await,
                role if role.starts_with("proxy-") => {
                    let (proxy, input) = input
                        .trim()
                        .split_once(' ')
                        .context("missing proxy address")?;
                    let proxy = Some(proxy.parse()?);
                    if role == "proxy-server" {
                        return server(input, proxy).await;
                    }
                    let (map, addr) = if role == "proxy-map" {
                        let (url, addr) = input.split_once(' ').context("missing relay map")?;
                        (Some(url.to_string()), addr)
                    } else {
                        (None, input)
                    };
                    let mut config = ClientConfig::new(Address::parse(addr)?);
                    config.http_proxy = proxy;
                    config.derp_map_url = map;
                    if role != "proxy-unapproved" {
                        config = config.approve_embedded();
                    }
                    match role {
                        "proxy-client"
                        | "proxy-map"
                        | "proxy-dual-stack"
                        | "proxy-slow-first"
                        | "proxy-reset-alternate" => {
                            return client(config).await;
                        }
                        "proxy-unapproved" => ensure!(matches!(
                            Client::connect(config).await,
                            Err(Error::UnapprovedRelay)
                        )),
                        "proxy-denied"
                        | "proxy-truncated"
                        | "proxy-delayed-denial"
                        | "proxy-no-ipv4"
                        | "proxy-no-ipv6"
                        | "proxy-mapped"
                        | "proxy-mapped-host" => ensure!(matches!(
                            Client::connect(config).await,
                            Err(Error::ProxyUnavailable)
                        )),
                        "proxy-invalid-tls" => {
                            ensure!(matches!(Client::connect(config).await, Err(Error::Tls)))
                        }
                        "proxy-cancel" => {
                            ensure!(
                                tokio::time::timeout(
                                    Duration::from_millis(500),
                                    Client::connect(config)
                                )
                                .await
                                .is_err()
                            );
                            // Stay alive so process teardown cannot masquerade as cancellation.
                            println!("cancelled");
                            let reply = tokio::task::spawn_blocking(|| {
                                let mut line = String::new();
                                io::stdin().read_line(&mut line).map(|_| line)
                            })
                            .await??;
                            ensure!(reply.trim() == "observed");
                        }
                        _ => bail!("unknown proxy role"),
                    }
                    println!("{}", json!({"ok":true}));
                    Ok(())
                }
                "client" => {
                    client(ClientConfig::new(Address::parse(input.trim())?).approve_embedded())
                        .await
                }
                "map" => {
                    let (url, addr) = input
                        .trim()
                        .split_once(' ')
                        .ok_or_else(|| anyhow::anyhow!("missing map URL"))?;
                    let mut config = ClientConfig::new(Address::parse(addr)?);
                    config.derp_map_url = Some(url.to_owned());
                    client(config).await
                }
                role @ ("unapproved" | "invalid-tls" | "wrong-psk") => {
                    refusal(role, input.trim()).await
                }
                "fixture" => fixture(input.trim()),
                _ => bail!("unknown test role"),
            }
        })
}

fn fixture(input: &str) -> Result<()> {
    let Ok(info) = Address::parse_allowing_no_psk(input) else {
        println!("rejected");
        return Ok(());
    };
    let key = Identity::from_secret([0x40; 32])?;
    ensure!(info.peer_key() == key.public_key());
    ensure!(info.discovery_key() == key.discovery_key());
    println!("{}", info.encode());
    Ok(())
}

async fn refusal(role: &str, input: &str) -> Result<()> {
    let config = ClientConfig::new(Address::parse(input)?);
    match role {
        "unapproved" => {
            ensure!(matches!(
                Client::connect(config).await,
                Err(Error::UnapprovedRelay)
            ));
            // On a fresh current-thread runtime Tokio resolves "localhost" using
            // a blocking worker; the Go side independently counts TCP accepts.
            ensure!(BLOCKING_THREADS.load(Ordering::Relaxed) == 0);
        }
        "invalid-tls" => ensure!(matches!(
            Client::connect(config.approve_embedded()).await,
            Err(Error::Tls)
        )),
        "wrong-psk" => {
            let client = Client::connect(config.approve_embedded()).await?;
            client.ping().await?;
            ensure!(
                tokio::time::timeout(Duration::from_secs(1), client.dial(1234))
                    .await
                    .is_err()
            );
            client.close().await?;
        }
        _ => bail!("invalid refusal case"),
    }
    println!("{}", json!({"ok":true}));
    Ok(())
}

async fn path_exchange(
    mut stream: Stream,
    path: impl Fn(tailcat::PeerKey) -> Option<tailcat::Path>,
) -> Result<()> {
    let key = stream.peer_key();
    let mut reply = vec![0; 64 * 1024];
    for phase in 0..3 {
        let observed = tokio::time::timeout(Duration::from_secs(22), async {
            loop {
                match path(key) {
                    Some(tailcat::Path::Direct(endpoint)) if phase != 1 => {
                        break if endpoint.is_ipv4() { "IPv4" } else { "IPv6" };
                    }
                    Some(tailcat::Path::Relay) if phase == 1 => break "Relay",
                    _ => tokio::time::sleep(Duration::from_millis(25)).await,
                }
            }
        })
        .await?;
        let expected = (0..reply.len())
            .map(|n| (n + phase * 31) as u8)
            .collect::<Vec<_>>();
        stream.write_all(&expected).await?;
        stream.read_exact(&mut reply).await?;
        ensure!(reply == expected, "path exchange mismatch");
        println!("{observed}");
    }
    stream.shutdown().await?;
    ensure!(
        stream.read(&mut [0]).await? == 0,
        "unexpected data after last exchange"
    );
    Ok(())
}

async fn server(input: &str, http_proxy: Option<std::net::SocketAddr>) -> Result<()> {
    let server = Server::start(ServerConfig {
        region: Some(serde_json::from_str(input)?),
        admission: Admission::Any,
        http_proxy,
        ..Default::default()
    })
    .await?;
    if http_proxy.is_some() {
        ensure!(server.status().await?.udp_port.is_none());
    }
    let mut listener = server.listen(1234).await?;
    println!("{}", server.address().encode());
    let mut stream = listener.accept().await?;
    receive(&mut stream, 53).await?;
    send(&mut stream, 167).await?;
    server.drain_tcp(Duration::from_secs(5)).await?;
    let direct = server
        .status()
        .await?
        .peers
        .iter()
        .any(|p| p.direct_endpoint.is_some());
    server.close().await?;
    println!("{}", json!({"ok":true, "direct":direct}));
    Ok(())
}

async fn client(config: ClientConfig) -> Result<()> {
    let proxied = config.http_proxy.is_some();
    let client = Client::connect(config).await?;
    if proxied {
        ensure!(client.status().await?.udp_port.is_none());
    }
    let mut stream = client.dial(1234).await?;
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
    client.close().await?;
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

async fn send(stream: &mut Stream, seed: u8) -> Result<()> {
    stream.write_all(&payload(seed)).await?;
    stream.shutdown().await?;
    Ok(())
}

async fn receive(stream: &mut Stream, seed: u8) -> Result<()> {
    let mut data = Vec::with_capacity(SIZE + 1);
    stream.take(SIZE as u64 + 1).read_to_end(&mut data).await?;
    ensure!(data == payload(seed), "corrupt or truncated stream");
    Ok(())
}
