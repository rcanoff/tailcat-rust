mod browser;
mod memory;
mod throughput;
mod workload;
use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::{
    io::{self, Write},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};
use tailcat::{
    Address, Admission, Client, ClientConfig, Error, Identity, Server, ServerConfig, Stream,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use workload::{receive, send, usage};

static PARKS: AtomicUsize = AtomicUsize::new(0);
static BLOCKING_THREADS: AtomicUsize = AtomicUsize::new(0);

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
                role @ ("throughput-server" | "throughput-client") => {
                    throughput::run(input.trim(), role == "throughput-client").await
                }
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
                        // The Go server need not send a reciprocal keepalive.
                        // Authenticate discovery before the first TCP stream.
                        client.disco_ping().await?;
                        ensure!(client.status().await?.active_tcp_connections == 0);
                        path_exchange(client.dial(1234).await?, |key| client.path(key)).await?;
                        client.drain_tcp(Duration::from_secs(5)).await?;
                        client.close().await?;
                    }
                    println!("{}", json!({"ok":true}));
                    Ok(())
                }
                "browser-server" => browser::run(input.trim()).await,
                "browser-client" => browser::dial(input.trim().parse()?).await,
                "keep-alive-server" => keep_alive_server(input.trim()).await,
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
                            wait_for("observed").await?;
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

async fn keep_alive_server(input: &str) -> Result<()> {
    let (region, requests): (_, usize) = serde_json::from_str(input)?;
    let server = Server::start(ServerConfig {
        region: Some(region),
        admission: Admission::Any,
        udp: tailcat::UdpMode::Disabled,
        ..Default::default()
    })
    .await?;
    let mut listener = server.listen(1234).await?;
    println!("{}", server.address().encode());
    let mut peer = None;
    let mut idle = tokio::task::JoinSet::new();
    for _ in 0..requests {
        let mut stream = listener.accept().await?;
        ensure!(*peer.get_or_insert(stream.peer_key()) == stream.peer_key());
        const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let mut request = [0; GET.len()];
        stream.read_exact(&mut request).await?;
        ensure!(request == GET);
        stream.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await?;
        // Keep reading until the client closes or resets this idle connection.
        idle.spawn(async move { stream.read_u8().await });
    }
    while let Some(result) = idle.join_next().await {
        ensure!(result?.is_err(), "unexpected second request");
    }
    server.close().await?;
    println!("{}", json!({"ok":true}));
    Ok(())
}

// Keep driving TCP on the current-thread runtime while the parent coordinates peers.
async fn wait_for(command: &'static str) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        ensure!(line.trim() == command, "peer lost synchronization");
        Ok(())
    })
    .await?
}

/// Reports a fixed stage name only. Diagnostics must never fail the exchange.
fn progress(started: Instant, stage: &'static str) {
    let _ = writeln!(io::stderr(), "# {stage} {}", started.elapsed().as_millis());
}

async fn server(input: &str, http_proxy: Option<std::net::SocketAddr>) -> Result<()> {
    let started = Instant::now();
    progress(started, "start");
    let server = Server::start(ServerConfig {
        region: Some(serde_json::from_str(input)?),
        admission: Admission::Any,
        http_proxy,
        ..Default::default()
    })
    .await?;
    progress(started, "registered");
    if http_proxy.is_some() {
        ensure!(server.status().await?.udp_port.is_none());
    }
    let mut listener = server.listen(1234).await?;
    progress(started, "listening");
    println!("{}", server.address().encode());
    let mut stream = listener.accept().await?;
    progress(started, "accepted");
    receive(&mut stream, 53).await?;
    progress(started, "request-received");
    send(&mut stream, 167).await?;
    progress(started, "reply-sent");
    // Delivery can outlast the drain budget. Let the client verify the reply
    // and EOF under the case deadline before starting the shutdown clock.
    wait_for("verified").await?;
    progress(started, "reply-confirmed");
    server.drain_tcp(Duration::from_secs(5)).await?;
    progress(started, "drained");
    let direct = server
        .status()
        .await?
        .peers
        .iter()
        .any(|p| p.direct_endpoint.is_some());
    server.close().await?;
    progress(started, "closed");
    println!("{}", json!({"ok":true, "direct":direct}));
    Ok(())
}

async fn client(config: ClientConfig) -> Result<()> {
    let started = Instant::now();
    progress(started, "start");
    let proxied = config.http_proxy.is_some();
    let client = Client::connect(config).await?;
    progress(started, "connected");
    if proxied {
        ensure!(client.status().await?.udp_port.is_none());
    }
    let mut stream = client.dial(1234).await?;
    progress(started, "dialed");
    tokio::time::sleep(Duration::from_millis(250)).await;
    let start = usage()?.0;
    PARKS.store(0, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let parks = PARKS.load(Ordering::Relaxed);
    let cpu = usage()?.0 - start;
    progress(started, "idle");
    send(&mut stream, 53).await?;
    progress(started, "request-sent");
    receive(&mut stream, 167).await?;
    progress(started, "reply-received");
    client.drain_tcp(Duration::from_secs(5)).await?;
    progress(started, "drained");
    let direct = client
        .status()
        .await?
        .peers
        .iter()
        .any(|p| p.direct_endpoint.is_some());
    client.close().await?;
    progress(started, "closed");
    println!(
        "{}",
        json!({"ok":true, "direct":direct, "parks":parks, "CPUms":cpu, "PeakKiB":usage()?.1})
    );
    Ok(())
}
