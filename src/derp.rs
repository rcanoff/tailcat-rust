// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// Adapted from spullara/tailcat-rs b24e19b; see THIRD_PARTY_NOTICES.md.
//! Native DERP v2 client. A connection authenticates with the WireGuard node key.
//! Datagram channels survive relay reconnections; delivery remains best effort.
#[cfg(test)]
use crate::wire;
use crate::{Identity, Node, Region, wire::*};
use anyhow::{Context, Result, anyhow, bail};
use futures_util::StreamExt;
use rand::{RngCore, rngs::OsRng};
use rustls::{
    ClientConfig, DigitallySignedStruct, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use sha2::{Digest, Sha256};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::{mpsc, watch},
    task::JoinHandle,
    time::{sleep, timeout},
};

/// One grant per authenticated peer generation. Queued packets keep their
/// original grant even if the same identity is admitted again.
#[derive(Default)]
pub(crate) struct RelayPermit {
    revoked: tokio_util::sync::CancellationToken,
    writing: tokio::sync::Mutex<()>,
}
impl RelayPermit {
    pub(crate) async fn invalidate(&self) {
        self.revoked.cancel();
        // Do not acknowledge revocation while a write is still being polled.
        let _idle = self.writing.lock().await;
    }
}
// Only the actor enqueues. Each queued or in-flight item holds one reference.
// The flag survives a session restart, including cancellation mid-write.
#[derive(Clone, Default)]
pub(crate) struct Writes(Arc<AtomicBool>);

impl Writes {
    pub(crate) fn packet(
        &self,
        key: [u8; 32],
        data: Vec<u8>,
        permit: Arc<RelayPermit>,
    ) -> Outbound {
        Outbound::Packet(
            key,
            data,
            permit,
            Receipt {
                writes: self.clone(),
                writing: false,
            },
        )
    }

    pub(crate) fn drain(
        &mut self,
        slot: mpsc::Permit<'_, Outbound>,
        done: watch::Sender<crate::Result<()>>,
    ) {
        if Arc::get_mut(&mut self.0).is_some() {
            // Nothing is queued or being written. Direct-only connections do
            // not have to wait for an unrelated relay reconnect.
            self.complete(done);
        } else {
            slot.send(Outbound::Drain(self.clone(), done));
        }
    }

    fn complete(&self, done: watch::Sender<crate::Result<()>>) {
        let result = if self.0.swap(false, Ordering::Relaxed) {
            Err(crate::Error::RelayUnavailable)
        } else {
            Ok(())
        };
        if done.send(result).is_err() && result.is_err() {
            self.0.store(true, Ordering::Relaxed);
        }
    }
}

pub(crate) struct Receipt {
    writes: Writes,
    writing: bool,
}
impl Drop for Receipt {
    fn drop(&mut self) {
        if self.writing {
            self.writes.0.store(true, Ordering::Relaxed);
        }
    }
}

pub(crate) enum Outbound {
    Packet([u8; 32], Vec<u8>, Arc<RelayPermit>, Receipt),
    Drain(Writes, watch::Sender<crate::Result<()>>),
}

pub struct DerpConnection {
    pub outgoing: mpsc::Sender<Outbound>,
    pub(crate) writes: Writes,
    pub incoming: mpsc::Receiver<Packet>,
    task: JoinHandle<()>,
    refresh: Arc<tokio::sync::Notify>,
}

impl DerpConnection {
    pub(crate) fn refresh(&self) {
        self.refresh.notify_one();
    }
    /// Best effort before shutdown. The same task reads and writes the relay,
    /// so keep consuming input until it reaches the FIFO marker.
    pub(crate) async fn flush_until(&mut self, deadline: tokio::time::Instant) {
        if Arc::get_mut(&mut self.writes.0).is_some() {
            return;
        }
        let flush = async {
            if let Ok(slot) = self.outgoing.reserve().await {
                let (done, mut result) = watch::channel(Ok(()));
                self.writes.drain(slot, done);
                let _ = result.changed().await;
            }
        };
        tokio::select! {
            _ = flush => (),
            _ = async { while self.incoming.recv().await.is_some() {} } => (),
            _ = tokio::time::sleep_until(deadline) => (),
        }
    }
    pub(crate) async fn shutdown(&mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }
}

impl Drop for DerpConnection {
    fn drop(&mut self) {
        self.task.abort();
    }
}

trait IoStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> IoStream for T {}
type RelayStream = BufReader<Box<dyn IoStream>>;

/// Connect and authenticate before returning. Subsequent failures reconnect to
/// any relay in the region without changing the channel handles.
struct Relay {
    key: Identity,
    region: Region,
    is_server: bool,
    proxy: Option<SocketAddr>,
}

pub async fn connect(
    private_key: &Identity,
    region: &Region,
    is_server: bool,
    proxy: Option<SocketAddr>,
) -> crate::Result<DerpConnection> {
    let relay = Relay {
        key: private_key.clone(),
        region: region.clone(),
        is_server,
        proxy,
    };
    let stream = timeout(Duration::from_secs(10), open_region(&relay))
        .await
        .map_err(|_| crate::Error::TimedOut)??;
    let (outgoing, rx) = mpsc::channel(256);
    let (tx, incoming) = mpsc::channel(256);
    let refresh = Arc::new(tokio::sync::Notify::new());
    let changed = refresh.clone();
    let task = tokio::spawn(async move {
        relay_loop(stream, relay, rx, tx, changed).await;
    });
    Ok(DerpConnection {
        outgoing,
        writes: Writes::default(),
        incoming,
        task,
        refresh,
    })
}

async fn open_region(relay: &Relay) -> crate::Result<RelayStream> {
    let region = &relay.region;
    let mut last_error = crate::Error::RelayUnavailable;
    for node in region.nodes.iter().filter(|n| !n.stun_only) {
        match timeout(
            Duration::from_secs(5),
            open_node(&relay.key, node, relay.is_server, relay.proxy),
        )
        .await
        {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => {
                last_error = error.downcast().unwrap_or(crate::Error::RelayUnavailable)
            }
            Err(_) => last_error = crate::Error::TimedOut,
        }
    }
    Err(last_error)
}

fn port_of(node: &Node) -> Result<u16> {
    if node.derp_port == 0 {
        Ok(443)
    } else {
        u16::try_from(node.derp_port).context("invalid DERP port")
    }
}

async fn relay_targets(node: &Node) -> Result<Vec<SocketAddr>> {
    let port = port_of(node)?;
    let mut targets = Vec::new();
    for s in [&node.ipv4, &node.ipv6] {
        if let Ok(ip) = s.parse::<IpAddr>() {
            targets.push(SocketAddr::new(ip, port));
        }
    }
    if (node.ipv4.is_empty() || node.ipv6.is_empty())
        && !node.host_name.is_empty()
        && let Ok(addrs) = tokio::net::lookup_host((node.host_name.as_str(), port)).await
    {
        for addr in addrs {
            if (addr.is_ipv4() && !node.ipv4.is_empty())
                || (addr.is_ipv6() && !node.ipv6.is_empty())
            {
                continue;
            }
            if !targets.contains(&addr) {
                targets.push(addr);
            }
        }
    }
    if targets.is_empty() {
        bail!("no usable addresses for DERP node {}", node.host_name);
    }
    Ok(targets)
}

async fn tcp_connect(node: &Node) -> Result<TcpStream> {
    let targets = relay_targets(node).await?;
    // Racing v4/v6 avoids serial delays on hosts with broken IPv6 routes.
    let mut attempts = futures_util::stream::FuturesUnordered::new();
    for (index, target) in targets.into_iter().enumerate() {
        attempts.push(async move {
            if index > 0 {
                sleep(Duration::from_millis(100 * index as u64)).await;
            }
            TcpStream::connect(target).await
        });
    }
    let mut error = None;
    while let Some(result) = attempts.next().await {
        match result {
            Ok(stream) => {
                stream.set_nodelay(true)?;
                return Ok(stream);
            }
            Err(e) => error = Some(e),
        }
    }
    Err(error
        .map(anyhow::Error::from)
        .unwrap_or_else(|| anyhow!("no DERP connection attempts")))
}

#[derive(Debug)]
struct NodeVerifier {
    normal: Arc<WebPkiServerVerifier>,
    expected_name: Option<ServerName<'static>>,
    expected_hash: Option<[u8; 32]>,
}

impl ServerCertVerifier for NodeVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if let Some(expected) = self.expected_hash {
            let actual: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
            if actual != expected {
                return Err(rustls::Error::General(
                    "DERP certificate hash mismatch".into(),
                ));
            }
            return Ok(ServerCertVerified::assertion());
        }
        self.normal.verify_server_cert(
            end_entity,
            intermediates,
            self.expected_name.as_ref().unwrap_or(server_name),
            ocsp,
            now,
        )
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.normal.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.normal.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.normal.supported_verify_schemes()
    }
}

fn verifier() -> Result<Arc<WebPkiServerVerifier>> {
    static VERIFIER: OnceLock<Arc<WebPkiServerVerifier>> = OnceLock::new();
    if let Some(v) = VERIFIER.get() {
        return Ok(v.clone());
    }
    let mut roots = rustls::RootCertStore::empty();
    // rustls-native-certs probes Unix PEM paths on iOS, not the system trust store.
    // Use the same public roots as the HTTPS relay map on this platform.
    #[cfg(target_os = "ios")]
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[cfg(not(target_os = "ios"))]
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    let v = WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .build()?;
    let _ = VERIFIER.set(v.clone());
    Ok(v)
}

async fn connect_proxy(proxy: SocketAddr, node: &Node) -> Result<TcpStream> {
    let port = port_of(node)?;
    // Use approved IP overrides without resolving the relay locally. Otherwise
    // send the validated DNS name to the proxy, not the certificate override.
    let [v4, v6] =
        [&node.ipv4, &node.ipv6].map(|s| s.parse::<IpAddr>().ok().map(|ip| ip.to_canonical()));
    let target = v4.or(v6);
    if node.ipv4 == "none" || node.ipv6 == "none" {
        // CONNECT cannot restrict proxy-side DNS to one address family.
        let ip = target
            .or_else(|| {
                node.host_name
                    .parse::<IpAddr>()
                    .ok()
                    .map(|ip| ip.to_canonical())
            })
            .context("proxy cannot enforce the requested address family")?;
        if (ip.is_ipv4() && node.ipv4 == "none") || (ip.is_ipv6() && node.ipv6 == "none") {
            bail!("excluded relay family");
        }
    }
    let primary = target
        .map(|ip| SocketAddr::new(ip, port).to_string())
        .unwrap_or_else(|| authority(&node.host_name, port));
    let Some(other) = v6.filter(|ip| v4.is_some() && Some(*ip) != v4) else {
        return connect_response(request_connect(proxy, &primary).await)
            .await?
            .context("proxy cannot reach relay");
    };
    // Race only until the first response byte. Once a proxy starts replying,
    // parse its entire decision before considering any alternate. The node
    // deadline bounds both the race and a stalled or truncated response.
    let alternate = SocketAddr::new(other, port).to_string();
    let first = request_connect(proxy, &primary);
    tokio::pin!(first);
    let second = request_connect(proxy, &alternate);
    tokio::pin!(second);
    let (result, remaining) = match timeout(Duration::from_millis(250), &mut first).await {
        Ok(result) => (result, second),
        Err(_) => tokio::select! {
            biased;
            result = &mut first => (result, second),
            result = &mut second => (result, first),
        },
    };
    match connect_response(result).await? {
        Some(stream) => Ok(stream),
        None => connect_response(remaining.await)
            .await?
            .context("proxy cannot reach relay"),
    }
}
async fn connect_response(ready: std::io::Result<TcpStream>) -> Result<Option<TcpStream>> {
    let Ok(mut stream) = ready else {
        return Ok(None);
    };
    match http_headers(&mut stream).await?.0 {
        200 => Ok(Some(stream)),
        502..=504 => Ok(None),
        _ => bail!("proxy refused CONNECT"),
    }
}
async fn request_connect(proxy: SocketAddr, target: &str) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy).await?;
    stream.set_nodelay(true)?;
    stream
        .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await?;
    if stream.peek(&mut [0]).await? == 0 {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    Ok(stream)
}
fn authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

async fn websocket(tls: impl IoStream + 'static, host: &str) -> Result<RelayStream> {
    use bytes::Bytes;
    use futures_util::SinkExt;
    use std::{future::ready, io};
    use tokio_util::io::{CopyToBytes, SinkWriter, StreamReader};
    use tokio_websockets::{ClientBuilder, Limits, Message};
    let (ws, response) = ClientBuilder::new()
        .uri(&format!("wss://{host}/derp"))?
        .limits(Limits::default().max_payload_len(Some(128 << 10)))
        .add_header("sec-websocket-protocol".parse()?, "derp".parse()?)?
        .connect_on(tls)
        .await?;
    if response
        .headers()
        .get("sec-websocket-protocol")
        .is_none_or(|value| value != "derp")
    {
        bail!("DERP WebSocket subprotocol was not negotiated");
    }
    let (write, read) = ws.split();
    let read = StreamReader::new(read.filter_map(|message| {
        ready(match message {
            Ok(m) if m.is_binary() => Some(Ok(Bytes::from(m.into_payload()))),
            Ok(m) if m.is_ping() || m.is_pong() => None,
            Ok(m) if m.is_close() => Some(Err(io::Error::from(io::ErrorKind::UnexpectedEof))),
            _ => Some(Err(io::Error::from(io::ErrorKind::InvalidData))),
        })
    }));
    let write = write
        .sink_map_err(io::Error::other)
        .with(|bytes: Bytes| ready(Ok::<_, io::Error>(Message::binary(bytes))));
    let io = tokio::io::join(read, SinkWriter::new(CopyToBytes::new(write)));
    Ok(BufReader::new(Box::new(io)))
}

async fn open_node(
    key: &Identity,
    node: &Node,
    is_server: bool,
    proxy: Option<SocketAddr>,
) -> Result<RelayStream> {
    if node.host_name.contains(['\r', '\n']) {
        bail!("invalid DERP hostname");
    }
    let mut expected_hash = None;
    let mut expected_name = None;
    if let Some(hash) = node.cert_name.strip_prefix("sha256-raw:") {
        let mut raw = [0; 32];
        hex::decode_to_slice(hash, &mut raw).context("invalid DERP certificate hash")?;
        expected_hash = Some(raw);
    } else if !node.cert_name.is_empty() {
        expected_name = Some(
            ServerName::try_from(node.cert_name.clone())
                .context("invalid DERP certificate name")?,
        );
    }
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(NodeVerifier {
        normal: tokio::task::spawn_blocking(verifier).await??,
        expected_name,
        expected_hash,
    }))
    .with_no_client_auth();
    let server_name =
        ServerName::try_from(node.host_name.clone()).context("invalid DERP hostname")?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let connect = || async {
        let tcp = match proxy {
            Some(addr) => connect_proxy(addr, node)
                .await
                .map_err(|_| crate::Error::ProxyUnavailable)?,
            None => tcp_connect(node).await?,
        };
        connector
            .connect(server_name.clone(), tcp)
            .await
            .map_err(|_| anyhow!(crate::Error::Tls))
    };
    let mut stream = BufReader::new(Box::new(connect().await?) as Box<dyn IoStream>);
    let host = if node.host_name.contains(':') {
        format!("[{}]", node.host_name)
    } else {
        node.host_name.clone()
    };
    let host = if port_of(node)? != 443 {
        format!("{host}:{}", port_of(node)?)
    } else {
        host
    };
    stream
        .write_all(
            format!(
                "GET /derp HTTP/1.1\r\nHost: {host}\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n"
            )
            .as_bytes(),
        )
        .await?;
    stream.flush().await?;
    if !read_http_upgrade(&mut stream).await? {
        // Retry only an HTTP refusal, never failed TLS or DERP authentication.
        // A new tunnel repeats the original destination and certificate checks.
        drop(stream);
        stream = websocket(connect().await?, &host).await?;
    }
    authenticate(&mut stream, key, is_server).await?;
    Ok(stream)
}

async fn http_headers<R: AsyncRead + Unpin>(stream: &mut R) -> Result<(u16, String)> {
    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") {
        if headers.len() >= 16384 {
            bail!("DERP HTTP headers too large");
        }
        headers.push(stream.read_u8().await?);
    }
    let text = String::from_utf8(headers).context("invalid HTTP headers")?;
    let mut status = text
        .lines()
        .next()
        .unwrap_or_default()
        .split_ascii_whitespace();
    if !matches!(status.next(), Some("HTTP/1.1" | "HTTP/1.0")) {
        bail!("invalid HTTP version");
    }
    let code = status
        .next()
        .filter(|s| s.len() == 3)
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|code| (100..=599).contains(code))
        .context("invalid HTTP status")?;
    Ok((code, text))
}

async fn read_http_upgrade<R: AsyncRead + Unpin>(stream: &mut R) -> Result<bool> {
    let (status, text) = http_headers(stream).await?;
    if status != 101 {
        return Ok(false);
    }
    let upgraded = text
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .any(|(name, value)| {
            name.eq_ignore_ascii_case("upgrade") && value.trim().eq_ignore_ascii_case("derp")
        });
    if !upgraded {
        bail!("DERP HTTP response lacks Upgrade: DERP");
    }
    Ok(true)
}

async fn authenticate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    key: &Identity,
    is_server: bool,
) -> Result<()> {
    let (kind, greeting) = read_frame(stream).await?;
    if kind != 1 || greeting.len() < 40 || &greeting[..8] != DERP_MAGIC {
        bail!("invalid DERP server greeting");
    }
    let server_key: [u8; 32] = greeting[8..40].try_into()?;
    let info = serde_json::to_vec(
        &serde_json::json!({ "version": 2, "CanAckPings": true, "AppName": if is_server { "tailcat-server" } else { "tailcat-client" } }),
    )?;
    let mut packet = key.public().to_vec();
    packet.extend(seal_box(&key.0, &server_key, &info)?);
    write_frame(stream, 2, &packet).await?;
    loop {
        let (kind, data) = read_frame(stream).await?;
        match kind {
            3 => {
                let info =
                    open_box(&key.0, &server_key, &data).context("DERP server authentication")?;
                let _: serde_json::Value =
                    serde_json::from_slice(&info).context("invalid DERP server info")?;
                write_frame(stream, 7, &[1]).await?;
                return Ok(());
            }
            6 => (),
            0x12 if data.len() == 8 => write_frame(stream, 0x13, &data).await?,
            _ => bail!("unexpected DERP frame {kind:#x} during authentication"),
        }
    }
}

async fn relay_session(
    stream: RelayStream,
    outgoing: &mut mpsc::Receiver<Outbound>,
    incoming: &mpsc::Sender<Packet>,
    recovering: &mut Option<tokio::time::Instant>,
) -> Result<()> {
    let healthy = tokio::sync::Notify::new();
    let deadline = *recovering;
    let mut session = std::pin::pin!(relay_frames(
        stream, outgoing, incoming, recovering, &healthy
    ));
    if let Some(deadline) = deadline {
        // Bound the entire session, including writes and channel backpressure.
        tokio::select! {
            biased;
            _ = tokio::time::sleep_until(deadline) => bail!("relay recovery timed out"),
            _ = healthy.notified() => (),
            result = &mut session => return result,
        }
    }
    session.await
}

async fn relay_frames(
    stream: RelayStream,
    outgoing: &mut mpsc::Receiver<Outbound>,
    incoming: &mpsc::Sender<Packet>,
    recovering: &mut Option<tokio::time::Instant>,
    healthy: &tokio::sync::Notify,
) -> Result<()> {
    let (reader, mut writer) = tokio::io::split(stream);
    // Keep an incomplete read_exact alive across unrelated select branches.
    // The session owns both halves: cancellation leaves no detached reader.
    let frames = futures_util::stream::unfold(reader, |mut reader| async move {
        let frame = timeout(Duration::from_secs(125), read_frame(&mut reader))
            .await
            .context("DERP keepalive timeout")
            .and_then(|r| r);
        Some((frame, reader))
    });
    tokio::pin!(frames);
    // Leave room for a round trip even if the relay reconnected near the
    // deadline. Subsequent heartbeats keep their normal cadence.
    let interval = Duration::from_secs(15);
    let now = tokio::time::Instant::now();
    let first = recovering.map_or(interval, |at| {
        interval.min(at.saturating_duration_since(now) / 2)
    });
    let mut heartbeat = tokio::time::interval_at(now + first, interval);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut pending = None;
    loop {
        tokio::select! {
            packet = outgoing.recv() => {
                let (destination, packet, permit, mut receipt) = match packet {
                    None => return Ok(()),
                    Some(Outbound::Drain(writes, done)) => {
                        // This FIFO marker never goes on the wire.
                        writes.complete(done);
                        continue;
                    }
                    Some(Outbound::Packet(key, bytes, grant, receipt)) => (key, bytes, grant, receipt),
                };
                let _writing=permit.writing.lock().await;
                if permit.revoked.is_cancelled(){continue;}
                receipt.writing = true;
                if packet.len() > MAX_PACKET { tracing::warn!(length = packet.len(), "discarding oversized DERP packet"); continue; }
                let mut body = destination.to_vec(); body.extend(packet);
                write_frame_until(&mut writer,4,&body,permit.revoked.cancelled()).await?;
                receipt.writing = false;
            }
            Some(frame)=frames.next()=> {
                let (kind,body)=frame?;
                match kind {
                    5 => {
                        if body.len() < 32 || body.len() > 32 + MAX_PACKET { bail!("invalid DERP packet length"); }
                        let source = body[..32].try_into()?;
                        // Backpressure the relay reader instead of discarding a burst
                        // from a fast peer before the userspace TCP stack can consume it.
                        if incoming.send((source, body[32..].to_vec())).await.is_err() { return Ok(()); }
                    }
                    0x12 if body.len() == 8 => write_frame(&mut writer, 0x13, &body).await?,
                    0x13 if pending.as_ref().is_some_and(|p: &[u8; 8]| body.as_slice() == p) => {
                        // Authentication alone isn't recovery. Require a live round trip.
                        pending = None;
                        // Commit before polling a possible buffered restart or EOF.
                        if recovering.take().is_some() { healthy.notify_one(); }
                    }
                    0x14 if !body.is_empty() => tracing::warn!("DERP health warning"),
                    0x15 => bail!("DERP server restarting"),
                    _ => (), // Keepalives, peer notifications and future extensions.
                }
            }
            _ = heartbeat.tick() => {
                if pending.is_some() { bail!("relay heartbeat timed out"); }
                let mut ping = [0; 8]; OsRng.fill_bytes(&mut ping);
                write_frame(&mut writer, 0x12, &ping).await?;
                pending = Some(ping);
            }
            _ = incoming.closed() => return Ok(()),
        }
    }
}

async fn relay_loop(
    mut stream: RelayStream,
    relay: Relay,
    mut outgoing: mpsc::Receiver<Outbound>,
    incoming: mpsc::Sender<Packet>,
    refresh: Arc<tokio::sync::Notify>,
) {
    use tokio::time::Instant;
    let mut delay = Duration::from_millis(100);
    let mut recovery_deadline = None;
    loop {
        tokio::select! {
            biased;
            _=refresh.notified()=>delay=Duration::from_millis(100),
            result=relay_session(stream,&mut outgoing,&incoming,&mut recovery_deadline)=>{
                if result.is_err(){tracing::debug!("DERP reconnecting");}
            }
        }
        if outgoing.is_closed() || incoming.is_closed() {
            return;
        }
        if recovery_deadline.is_none() {
            delay = Duration::from_millis(100);
        }
        let deadline =
            *recovery_deadline.get_or_insert_with(|| Instant::now() + Duration::from_secs(60));
        loop {
            tokio::select! {
                _ = sleep(delay) => (),
                _=refresh.notified()=>delay=Duration::from_millis(100),
                _ = incoming.closed() => return,
                _ = tokio::time::sleep_until(deadline) => return,
            }
            if outgoing.is_closed() || Instant::now() >= deadline {
                return;
            }
            delay = (delay * 2).min(Duration::from_secs(10));
            let attempt = tokio::select! {
                _=refresh.notified()=>{delay=Duration::from_millis(100);continue;}
                result=tokio::time::timeout_at(deadline.min(Instant::now()+Duration::from_secs(10)),open_region(&relay))=>result,
            };
            match attempt {
                Ok(Ok(connected)) => {
                    stream = connected;
                    break;
                }
                Ok(Err(_)) => tracing::debug!("DERP reconnect failed"),
                Err(_) => tracing::debug!("DERP reconnect timed out"),
            }
        }
    }
}

#[cfg(test)]
#[path = "../tests/support/relay.rs"]
mod local;
#[cfg(test)]
pub(crate) use local::start_local_relay;

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "ios")]
    #[test]
    fn ios_relay_verifier_rejects_an_untrusted_issuer_without_a_system_pem_bundle() {
        let verifier = verifier().expect("relay trust must not require a filesystem CA bundle");
        let cert = rcgen::generate_simple_self_signed(vec!["relay.invalid".into()]).unwrap();
        let result = verifier.verify_server_cert(
            cert.cert.der(),
            &[],
            &ServerName::try_from("relay.invalid").unwrap(),
            &[],
            UnixTime::now(),
        );
        assert!(matches!(
            result,
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer
            ))
        ));
    }

    #[tokio::test]
    async fn startup_distinguishes_proxy_refusal_from_a_setup_deadline_without_disclosing_details()
    {
        use crate::{Error, Server, ServerConfig};
        for expected in [Error::ProxyUnavailable, Error::TimedOut] {
            let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let config = ServerConfig {
                http_proxy: Some(proxy.local_addr().unwrap()),
                region: Some(Region {
                    nodes: vec![Node {
                        host_name: "private-relay.invalid".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                ..Default::default()
            };
            let serve = async {
                let (mut connection, _) = proxy.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(connection.read_u8().await.unwrap());
                }
                assert!(request.starts_with(b"CONNECT private-relay.invalid:443 "));
                if expected == Error::ProxyUnavailable {
                    connection
                        .write_all(b"HTTP/1.1 403 private-response\r\n\r\n")
                        .await
                        .unwrap();
                } else {
                    tokio::time::pause();
                    tokio::time::advance(Duration::from_secs(6)).await;
                    let mut byte = [0];
                    let _ = connection.read(&mut byte).await;
                }
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(15), async {
                tokio::join!(Server::start(config), serve)
            })
            .await
            .unwrap();
            let Err(error) = result else {
                panic!("a required proxy was bypassed")
            };
            assert_eq!(error, expected);
            let display = format!("{error} {error:?}");
            assert!(!display.contains("private-") && !display.contains("127.0.0.1"));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_interrupted_relay_write_fails_the_next_drain_across_reconnect() {
        let (send, mut outgoing) = mpsc::channel(2);
        let (incoming, _recv) = mpsc::channel(1);
        let mut writes = Writes::default();
        let (stream, _stalled) = tokio::io::duplex(8);
        let (done, mut flushed) = watch::channel(Ok(()));
        send.try_send(writes.packet([1; 32], vec![7; 64], Arc::default()))
            .unwrap();
        writes.drain(send.try_reserve().unwrap(), done);
        let mut deadline = None;
        let result = relay_session(
            BufReader::new(Box::new(stream)),
            &mut outgoing,
            &incoming,
            &mut deadline,
        )
        .await;
        assert!(result.is_err());
        assert!(!flushed.has_changed().unwrap());
        let (stream, _reconnected) = tokio::io::duplex(128);
        let (session, ()) = tokio::join!(
            relay_session(
                BufReader::new(Box::new(stream)),
                &mut outgoing,
                &incoming,
                &mut deadline
            ),
            async {
                flushed.changed().await.unwrap();
                assert_eq!(*flushed.borrow(), Err(crate::Error::RelayUnavailable));
                let (done, mut next) = watch::channel(Ok(()));
                writes.drain(send.try_reserve().unwrap(), done);
                next.changed().await.unwrap();
                assert_eq!(*next.borrow(), Ok(()));
                drop(send);
            }
        );
        session.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn drain_waits_for_the_preceding_frame_on_a_stalled_writer() {
        let (send, mut outgoing) = mpsc::channel(2);
        let (incoming, _recv) = mpsc::channel(1);
        let (stream, mut reader) = tokio::io::duplex(8);
        let mut writes = Writes::default();
        let (done, mut flushed) = watch::channel(Ok(()));
        send.try_send(writes.packet([1; 32], vec![7; 64], Arc::default()))
            .unwrap();
        writes.drain(send.try_reserve().unwrap(), done);
        drop(send);
        let mut deadline = None;
        let (result, ()) = tokio::join!(
            relay_session(
                BufReader::new(Box::new(stream)),
                &mut outgoing,
                &incoming,
                &mut deadline
            ),
            async {
                assert!(
                    timeout(Duration::from_secs(1), flushed.changed())
                        .await
                        .is_err()
                );
                let (kind, body) = read_frame(&mut reader).await.unwrap();
                assert_eq!(kind, 4);
                assert_eq!(&body[32..], &[7; 64]);
                flushed.changed().await.unwrap();
                assert_eq!(*flushed.borrow(), Ok(()));
            }
        );
        result.unwrap();
    }

    #[tokio::test]
    async fn cancellation_before_header_keeps_the_other_peer_on_the_same_session() {
        timeout(Duration::from_secs(2), async {
            let (send, mut outgoing) = mpsc::channel(1);
            let (incoming, _recv) = mpsc::channel(1);
            // Exactly one send-packet frame fits. The second header must block.
            let (stream, mut reader) = tokio::io::duplex(5 + 32 + 1);
            let mut deadline = None;
            let (session, ()) = tokio::join!(
                relay_session(
                    BufReader::new(Box::new(stream)),
                    &mut outgoing,
                    &incoming,
                    &mut deadline
                ),
                async {
                    let revoked = Arc::new(RelayPermit::default());
                    send.send(Writes::default().packet([1; 32], vec![1], Arc::default()))
                        .await
                        .unwrap();
                    send.send(Writes::default().packet([2; 32], vec![2], revoked.clone()))
                        .await
                        .unwrap();
                    // Capacity one: this enqueue requires the writer to have
                    // taken the second packet before we invalidate its grant.
                    send.send(Writes::default().packet([1; 32], vec![3], Arc::default()))
                        .await
                        .unwrap();
                    revoked.invalidate().await;
                    drop(send);
                    for n in [1, 3] {
                        let (kind, body) = read_frame(&mut reader).await.unwrap();
                        assert_eq!(kind, 4);
                        assert_eq!(&body[..32], &[1; 32]);
                        assert_eq!(&body[32..], &[n]);
                    }
                }
            );
            session.unwrap();
        })
        .await
        .expect("stalled peer interrupted the shared relay");
    }

    #[tokio::test]
    async fn revoked_packets_do_not_survive_a_stalled_relay_or_reauthorization() {
        timeout(Duration::from_secs(2), async {
            let (send, mut outgoing) = mpsc::channel(4);
            let (incoming, _recv) = mpsc::channel(1);
            let peer = [7; 32];
            let prior = Arc::new(RelayPermit::default());
            send.try_send(Writes::default().packet(peer, vec![1; 1024], prior.clone()))
                .unwrap();
            send.try_send(Writes::default().packet(peer, b"queued".to_vec(), prior.clone()))
                .unwrap();
            let (stream, mut stalled) = tokio::io::duplex(8);
            let mut deadline = None;
            let (result, ()) = tokio::join!(
                relay_session(
                    BufReader::new(Box::new(stream)),
                    &mut outgoing,
                    &incoming,
                    &mut deadline
                ),
                async {
                    stalled.read_exact(&mut [0]).await.unwrap();
                    prior.invalidate().await;
                }
            );
            assert!(
                result.is_err(),
                "a partially written frame requires a fresh session"
            );
            send.try_send(Writes::default().packet(peer, b"new".to_vec(), Arc::default()))
                .unwrap();
            drop(send);
            let (stream, mut recovered) = tokio::io::duplex(2048);
            relay_session(
                BufReader::new(Box::new(stream)),
                &mut outgoing,
                &incoming,
                &mut deadline,
            )
            .await
            .unwrap();
            let (kind, frame) = read_frame(&mut recovered).await.unwrap();
            assert_eq!(kind, 4);
            assert_eq!(&frame[32..], b"new");
        })
        .await
        .expect("revocation must not wait for a stalled writer");
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_relay_can_prove_liveness_before_the_original_deadline() {
        let (send, mut outgoing) = mpsc::channel(1);
        let (incoming, _recv) = mpsc::channel(1);
        let (socket, mut relay) = tokio::io::duplex(128);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut recovering = Some(deadline);
        let (result, ()) = tokio::join!(
            relay_session(
                BufReader::new(Box::new(socket)),
                &mut outgoing,
                &incoming,
                &mut recovering
            ),
            async {
                let (kind, ping) = read_frame(&mut relay).await.unwrap();
                assert_eq!(kind, 0x12);
                sleep(Duration::from_millis(200)).await;
                write_frame(&mut relay, 0x13, &ping).await.unwrap();
                tokio::time::sleep_until(deadline + Duration::from_secs(1)).await;
                drop(send);
            }
        );
        result.unwrap();
        assert!(recovering.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn authenticated_but_silent_sessions_share_one_recovery_deadline() {
        let (_send, mut outgoing) = mpsc::channel(1);
        let (incoming, _recv) = mpsc::channel(1);
        let start = tokio::time::Instant::now();
        let deadline = start + Duration::from_secs(45);
        let mut recovering = Some(deadline);
        for _ in 0..2 {
            let (socket, _silent) = tokio::io::duplex(128);
            let stream = BufReader::new(Box::new(socket) as Box<dyn IoStream>);
            assert!(
                relay_session(stream, &mut outgoing, &incoming, &mut recovering)
                    .await
                    .is_err()
            );
            assert_eq!(recovering, Some(deadline));
        }
        assert!(start.elapsed() >= Duration::from_secs(45));
        assert!(start.elapsed() < Duration::from_secs(46));
    }

    #[tokio::test(start_paused = true)]
    async fn matched_heartbeat_resets_recovery_before_a_buffered_restart() {
        let (_send, mut outgoing) = mpsc::channel(1);
        let (incoming, _recv) = mpsc::channel(1);
        let mut recovering = Some(tokio::time::Instant::now() + Duration::from_secs(17));
        let (socket, mut relay) = tokio::io::duplex(128);
        let stream = BufReader::new(Box::new(socket) as Box<dyn IoStream>);
        let restart = async {
            let (kind, ping) = read_frame(&mut relay).await.unwrap();
            assert_eq!(kind, 0x12);
            write_frame(&mut relay, 0x13, &ping).await.unwrap();
            write_frame(&mut relay, 0x15, &[]).await.unwrap();
        };
        let (result, ()) = tokio::join!(
            relay_session(stream, &mut outgoing, &incoming, &mut recovering),
            restart
        );
        assert!(result.is_err());
        assert!(recovering.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn recovery_deadline_interrupts_a_blocked_heartbeat_write() {
        let (_send, mut outgoing) = mpsc::channel(1);
        let (incoming, _recv) = mpsc::channel(1);
        let start = tokio::time::Instant::now();
        let deadline = start + Duration::from_secs(16);
        let mut recovering = Some(deadline);
        let (socket, _unread) = tokio::io::duplex(1);
        let stream = BufReader::new(Box::new(socket) as Box<dyn IoStream>);
        let result = relay_session(stream, &mut outgoing, &incoming, &mut recovering).await;
        assert!(result.is_err());
        assert_eq!(recovering, Some(deadline));
        assert!(start.elapsed() >= Duration::from_secs(16));
        assert!(start.elapsed() < Duration::from_secs(17));
    }

    #[tokio::test]
    async fn dns_never_extends_a_pinned_or_disabled_family() {
        for (host, ipv4, ipv6, expected) in [
            ("127.0.0.2", "127.0.0.1", "", "127.0.0.1:443"),
            ("::1", "", "::2", "[::2]:443"),
            ("127.0.0.1", "none", "::1", "[::1]:443"),
        ] {
            let node = Node {
                host_name: host.into(),
                ipv4: ipv4.into(),
                ipv6: ipv6.into(),
                ..Default::default()
            };
            assert_eq!(
                relay_targets(&node).await.unwrap(),
                [expected.parse::<SocketAddr>().unwrap()]
            );
            if ipv4 == "none" {
                assert!(node.stun_target(false).is_none());
            }
        }
    }

    #[tokio::test]
    async fn frame_roundtrip_and_size_limits() {
        let (mut a, mut b) = tokio::io::duplex(128);
        let sender = tokio::spawn(async move {
            write_frame(&mut a, 4, b"hello").await.unwrap();
        });
        assert_eq!(read_frame(&mut b).await.unwrap(), (4, b"hello".to_vec()));
        sender.await.unwrap();
        let mut oversized: &[u8] = &[4, 255, 255, 255, 255];
        assert!(read_frame(&mut oversized).await.is_err());
    }

    #[tokio::test]
    async fn authentication_uses_nacl_and_protocol_v2() {
        let client_key = Identity([7; 32]);
        let server_key = Identity([8; 32]);
        let expected = client_key.public();
        let (mut client, mut server) = tokio::io::duplex(8192);
        let task = tokio::spawn(async move {
            let mut greeting = DERP_MAGIC.to_vec();
            greeting.extend(server_key.public());
            write_frame(&mut server, 1, &greeting).await.unwrap();
            let (kind, body) = read_frame(&mut server).await.unwrap();
            assert_eq!(kind, 2);
            assert_eq!(body[..32], expected);
            let info = open_box(&server_key.0, &expected, &body[32..]).unwrap();
            let json: serde_json::Value = serde_json::from_slice(&info).unwrap();
            assert_eq!(json["version"], 2);
            assert_eq!(json["AppName"], "tailcat-client");
            assert_eq!(json["CanAckPings"], true);
            let info = seal_box(&server_key.0, &expected, br#"{"version":2}"#).unwrap();
            write_frame(&mut server, 3, &info).await.unwrap();
            assert_eq!(read_frame(&mut server).await.unwrap(), (7, vec![1]));
        });
        authenticate(&mut client, &client_key, false).await.unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn http_upgrade_preserves_following_protocol_bytes() {
        let mut data: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n\x01\x02";
        assert!(read_http_upgrade(&mut data).await.unwrap());
        assert_eq!(data, &[1, 2]);
        let mut rejected: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n";
        assert!(!read_http_upgrade(&mut rejected).await.unwrap());
    }

    #[tokio::test]
    async fn real_tls_relay_routes_authenticated_packets() {
        let (region, _guard) = start_local_relay().await.unwrap();
        let a = Identity::generate();
        let b = Identity::generate();
        let mut first = connect(&a, &region, false, None).await.unwrap();
        let mut second = connect(&b, &region, true, None).await.unwrap();
        first
            .outgoing
            .send(
                first
                    .writes
                    .packet(b.public(), b"hello".to_vec(), Arc::default()),
            )
            .await
            .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(2), second.incoming.recv())
                .await
                .unwrap()
                .unwrap(),
            (a.public(), b"hello".to_vec())
        );
        second
            .outgoing
            .send(
                second
                    .writes
                    .packet(a.public(), b"world".to_vec(), Arc::default()),
            )
            .await
            .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(2), first.incoming.recv())
                .await
                .unwrap()
                .unwrap(),
            (b.public(), b"world".to_vec())
        );
    }

    /// Issue #84: a peer's last packet must outlive a failed reply to that peer.
    /// The paused clock keeps the relay's own timeouts independent of host load.
    #[tokio::test(start_paused = true)]
    async fn relay_forwards_a_received_packet_when_a_reply_to_its_sender_fails() {
        const PIPE: usize = 64;
        let sender = Identity::generate();
        let recipient = [2; 32];
        let (forward, mut forwarded) = mpsc::channel(1);
        let clients = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
        clients.lock().await.insert(recipient, forward);
        let (mut departing, stream) = tokio::io::duplex(PIPE);
        let relay = tokio::spawn(super::local::local_relay_client(
            stream,
            Identity::generate(),
            clients.clone(),
        ));
        authenticate(&mut departing, &sender, false).await.unwrap();

        // The reply cannot fit in the pipe. Its first byte proves the relay is
        // writing it, and leaving the rest unread keeps that write pending.
        clients.lock().await[&sender.public()]
            .try_send(([3; 32], vec![0; PIPE]))
            .unwrap();
        assert_eq!(departing.read_u8().await.unwrap(), 5);

        // The relay ignores the second frame, which cannot fit in the pipe
        // either. Finishing it proves the relay read past the whole packet.
        let mut packet = recipient.to_vec();
        packet.extend(b"final");
        write_frame(&mut departing, 4, &packet).await.unwrap();
        write_frame(&mut departing, 7, &[1; PIPE]).await.unwrap();

        // Departure fails the pending reply. Only forwarding matters here, not
        // how the relay reports the disconnect.
        drop(departing);
        let _ = relay.await.unwrap();
        // No sender outlives the relay and this map, so recv cannot stall.
        drop(clients);
        let received = forwarded
            .recv()
            .await
            .expect("the relay discarded a packet it had already received");
        assert_eq!(received, (sender.public(), b"final".to_vec()));
    }
}
