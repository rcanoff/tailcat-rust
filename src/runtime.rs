// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// Adapted from spullara/tailcat-rs b24e19b; see THIRD_PARTY_NOTICES.md.
//! Native runtime. One task owns the WireGuard peers and userspace TCP stack.
//! Application streams are bounded duplex pipes; TCP FIN is propagated independently
//! in each direction, and drain waits for outstanding packets before shutdown.
use crate::{
    Error, Listener, PeerKey, ServerConfig, Stream, derp,
    protocol::{self, ConnInfo, DISCO_MAGIC, Identity, Region, open_disco, seal_disco},
};
use anyhow::{Context as _, Result, anyhow};
use boringtun::noise::{Tunn, TunnResult};
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{self, State},
    time::Instant as SmolInstant,
    wire::{
        HardwareAddress, IpCidr, IpEndpoint, IpProtocol, Ipv6Packet, TcpControl, TcpPacket, TcpRepr,
    },
};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    net::UdpSocket,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
};
use tokio_util::sync::CancellationToken;

const BUFFER_SIZE: usize = 64 * 1024;
// Reserve one extra receive window for unread bytes at TIME-WAIT.
// Two application pipes + two RX windows + one TX window = 256 KiB.
const TCP_RX: usize = 48 * 1024;
const TCP_TX: usize = 32 * 1024;
// A TCP window can arrive as a burst of encrypted UDP packets. Small socket
// defaults drop these bursts before the actor can receive them.
const UDP_RECEIVE_BUFFER_SIZE: usize = 512 * 1024;
const MAX_PEERS: usize = 1024;
// Reserve capacity before creating a socket, including half-open connections.
const MAX_CONNECTIONS: usize = 32;
const ACCEPT_BACKLOG: usize = 16;
const MAX_CANDIDATES: usize = 32;
const MAX_PENDING_PINGS: usize = 128;

pub(crate) fn connection_error(error: anyhow::Error) -> Error {
    error.downcast::<Error>().unwrap_or(Error::RelayUnavailable)
}

#[derive(Debug, Clone)]
pub struct PingResult {
    pub latency: Duration,
    pub endpoint: Option<SocketAddr>,
    pub derp_region_id: i64,
}

/// A consistent snapshot taken by the task that owns the network stack.
#[derive(Debug, Clone)]
pub struct RuntimeStatus {
    pub address: Ipv6Addr,
    pub public_key: PeerKey,
    pub derp_region_id: i64,
    pub active_tcp_connections: usize,
    pub peers: Vec<PeerStatus>,
}

#[derive(Debug, Clone)]
pub struct PeerStatus {
    pub public_key: PeerKey,
    pub address: Ipv6Addr,
    pub direct_endpoint: Option<SocketAddr>,
    pub handshake_age: Option<Duration>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

pub(crate) struct Handle {
    pub(crate) commands: mpsc::Sender<Command>,
    cancel: CancellationToken,
}
impl Handle {
    pub(crate) async fn status(&self) -> crate::Result<RuntimeStatus> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::Status(tx))
            .await
            .map_err(|_| Error::Closed)?;
        rx.await.map_err(|_| Error::Closed)
    }
    pub(crate) async fn drain(&self, timeout: Duration) -> crate::Result<()> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::Drain(tx))
            .await
            .map_err(|_| Error::Closed)?;
        tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| Error::TimedOut)?
            .map_err(|_| Error::Closed)?;
        // Let the final FIN acknowledgement reach the relay writer.
        tokio::time::sleep(Duration::from_millis(50)).await;
        Ok(())
    }
    pub(crate) async fn close(&self) {
        self.cancel.cancel();
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

pub(crate) enum Command {
    Listen {
        port: u16,
        result: oneshot::Sender<crate::Result<Listener>>,
    },
    Status(oneshot::Sender<RuntimeStatus>),
    Dial {
        port: u16,
        result: oneshot::Sender<crate::Result<Stream>>,
    },
    Ping {
        disco: bool,
        result: oneshot::Sender<Result<PingResult>>,
    },
    Drain(oneshot::Sender<()>),
}
enum Delivery {
    Dial(oneshot::Sender<crate::Result<Stream>>),
    Accept {
        queue: mpsc::Sender<Stream>,
        permit: mpsc::OwnedPermit<Stream>,
    },
}
impl Delivery {
    fn cancelled(&self) -> bool {
        match self {
            Self::Dial(tx) => tx.is_closed(),
            Self::Accept { queue, .. } => queue.is_closed(),
        }
    }
}

struct Link {
    socket: SocketHandle,
    // A listening smoltcp socket has no remote endpoint until it accepts its
    // SYN. Remember the intended flow now to deduplicate retransmissions.
    flow: (IpEndpoint, IpEndpoint),
    pipe: DuplexStream,
    tail: VecDeque<u8>,
    pending: Option<(Stream, Delivery)>,
    _slot: Arc<OwnedSemaphorePermit>,
    write_closed: bool,
    read_closed: bool,
    started: Instant,
}
struct Peer {
    key: [u8; 32],
    disco_key: [u8; 32],
    tunnel: Tunn,
    direct: Option<(SocketAddr, Instant)>,
    candidates: Vec<SocketAddr>,
}
struct PendingPing {
    started: Instant,
    sent: Instant,
    disco: bool,
    txid: [u8; 12],
    result: oneshot::Sender<Result<PingResult>>,
}

pub(crate) struct Actor {
    key: Identity,
    local: Ipv6Addr,
    region: Region,
    config: Option<ServerConfig>,
    server: Option<[u8; 32]>,
    preshared_key: Option<[u8; 32]>,
    peers: HashMap<[u8; 32], Peer>,
    device: PacketDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    links: Vec<Link>,
    slots: Arc<Semaphore>,
    relay_only: bool,
    commands: mpsc::Receiver<Command>,
    listeners: HashMap<u16, mpsc::Sender<Stream>>,
    cancel: CancellationToken,
    relay: derp::DerpConnection,
    udp: Arc<UdpSocket>,
    udp6: Option<Arc<UdpSocket>>,
    endpoints: Vec<SocketAddr>,
    next_port: u16,
    start: Instant,
    last_timers: Instant,
    last_advertise: Instant,
    pings: Vec<PendingPing>,
    // Transactions bind a direct-path candidate to an authenticated pong.
    probes: HashMap<[u8; 12], ([u8; 32], SocketAddr, Instant)>,
    drains: Vec<oneshot::Sender<()>>,
    stun_txid: [u8; 12],
}
impl Actor {
    pub(crate) async fn start(
        key: Identity,
        region: Region,
        config: Option<ServerConfig>,
        server: Option<ConnInfo>,
        relay_only: bool,
    ) -> Result<Handle> {
        let (mut actor, handle) = Self::new(key, region, config, server, relay_only).await?;
        actor.send_stun().await;
        tokio::spawn(async move {
            actor.run().await;
        });
        Ok(handle)
    }

    async fn new(
        key: Identity,
        region: Region,
        config: Option<ServerConfig>,
        server: Option<ConnInfo>,
        relay_only: bool,
    ) -> Result<(Self, Handle)> {
        let relay = derp::connect(&key, &region, config.is_some()).await?;
        let udp = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
        configure_udp_receive_buffer(&udp).context("configure IPv4 UDP receive buffer")?;
        let port = udp.local_addr()?.port();
        let udp6 = bind_udp6(port).ok().map(Arc::new);
        if let Some(socket) = &udp6 {
            configure_udp_receive_buffer(socket).context("configure IPv6 UDP receive buffer")?;
        }
        let mut endpoints = Vec::new();
        if !relay_only && let Ok(interfaces) = if_addrs::get_if_addrs() {
            for iface in interfaces {
                let ip = iface.ip();
                // Hermetic unit peers must not probe LAN, bridge or VPN interfaces.
                #[cfg(test)]
                if !ip.is_loopback() {
                    continue;
                }
                if !ip.is_unspecified()
                    && !ip.is_multicast()
                    && match ip {
                        IpAddr::V4(_) => true,
                        IpAddr::V6(ip) => udp6.is_some() && !ip.is_unicast_link_local(),
                    }
                {
                    remember_endpoint(&mut endpoints, SocketAddr::new(ip, port));
                }
            }
        }
        let local = protocol::tc_addr_for_key(&key.public());
        let mut device = PacketDevice::default();
        let mut iface_config = Config::new(HardwareAddress::Ip);
        iface_config.random_seed = rand::random();
        let mut iface = Interface::new(iface_config, &mut device, SmolInstant::from_millis(0));
        iface.update_ip_addrs(|ips| {
            ips.push(IpCidr::new(local.into(), 128)).unwrap();
        });
        iface
            .routes_mut()
            .add_default_ipv6_route(local)
            .map_err(|e| anyhow!("route: {e:?}"))?;
        let (tx, commands) = mpsc::channel(128);
        let cancel = CancellationToken::new();
        let mut actor = Self {
            key,
            local,
            region,
            relay_only,
            slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            server: server.as_ref().map(|s| s.server_public),
            preshared_key: config
                .as_ref()
                .and_then(|c| c.preshared_key)
                .or_else(|| server.as_ref().and_then(|s| s.preshared_key)),
            config,
            peers: HashMap::new(),
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            links: vec![],
            commands,
            listeners: HashMap::new(),
            cancel: cancel.clone(),
            relay,
            udp,
            udp6,
            endpoints,
            next_port: 32768,
            start: Instant::now(),
            last_timers: Instant::now(),
            last_advertise: Instant::now() - Duration::from_secs(60),
            pings: vec![],
            probes: HashMap::new(),
            drains: vec![],
            stun_txid: rand::random(),
        };
        if let Some(info) = server {
            actor.add_peer(info.server_public, info.server_disco_public.unwrap());
        }
        Ok((
            actor,
            Handle {
                commands: tx,
                cancel,
            },
        ))
    }
    fn add_peer(&mut self, key: [u8; 32], disco_key: [u8; 32]) {
        if self.peers.contains_key(&key)
            || self.peers.len() >= MAX_PEERS
            || key == [0; 32]
            || disco_key == [0; 32]
            || key == disco_key
            || self.peers.keys().any(|other| other[..10] == key[..10])
        {
            return;
        }
        let index = (self.peers.len() + 1) as u32;
        let tunnel = Tunn::new(
            self.key.0.into(),
            key.into(),
            self.preshared_key,
            Some(25),
            index,
            None,
        );
        self.peers.insert(
            key,
            Peer {
                key,
                disco_key,
                tunnel,
                direct: None,
                candidates: vec![],
            },
        );
    }
    async fn run(&mut self) {
        let mut interval = tokio::time::interval(Duration::from_millis(2));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut udp_buf = vec![0; 65536];
        let mut udp6_buf = vec![0; 65536];
        let udp6 = self.udp6.clone();
        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => break,
                Some(command) = self.commands.recv() => self.command(command).await,
                packet = self.relay.incoming.recv() => {
                    match packet { Some((key,data)) => self.incoming(key, data, None).await, None => break }
                }
                packet = self.udp.recv_from(&mut udp_buf) => {
                    if let Ok((n,source)) = packet { self.udp_packet(&udp_buf[..n],source).await; }
                }
                packet = async { match &udp6 {Some(socket)=>socket.recv_from(&mut udp6_buf).await,None=>std::future::pending().await} } => {
                    if let Ok((n,source)) = packet { self.udp_packet(&udp6_buf[..n],source).await; }
                }
                _ = interval.tick() => {}
            }
            self.tick().await;
        }
    }
    async fn command(&mut self, command: Command) {
        match command {
            Command::Listen { mut port, result } => {
                self.listeners.retain(|_, tx| !tx.is_closed());
                if port == 0 {
                    port = (49152..=65535)
                        .find(|p| !self.listeners.contains_key(p))
                        .unwrap_or(0);
                }
                if port == 0 || self.listeners.contains_key(&port) {
                    let _ = result.send(Err(Error::PortInUse));
                    return;
                }
                let (tx, incoming) = mpsc::channel(ACCEPT_BACKLOG);
                self.listeners.insert(port, tx);
                let _ = result.send(Ok(Listener { port, incoming }));
            }
            Command::Status(result) => {
                let _ = result.send(self.status());
            }
            Command::Dial {
                port: remote,
                result,
            } => {
                if result.is_closed() {
                    return;
                }
                let Ok(slot) = self.slots.clone().try_acquire_owned() else {
                    let _ = result.send(Err(Error::Capacity));
                    return;
                };
                let peer = self.server.expect("dial is client-only");
                let target = IpEndpoint::new(protocol::tc_addr_for_key(&peer).into(), remote);
                let local = loop {
                    let port = self.next_port;
                    self.next_port = port.checked_add(1).unwrap_or(32768);
                    if !self.links.iter().any(|link| link.flow.0.port == port) {
                        break IpEndpoint::new(self.local.into(), port);
                    }
                };
                let mut socket = new_socket();
                if socket.connect(self.iface.context(), target, local).is_err() {
                    let _ = result.send(Err(Error::ConnectionRefused));
                    return;
                }
                self.insert_link(
                    socket,
                    (local, target),
                    PeerKey(peer),
                    slot,
                    Delivery::Dial(result),
                );
                self.advertise().await;
            }
            Command::Ping { disco, result } => {
                if result.is_closed() {
                    return;
                }
                self.pings.retain(|ping| !ping.result.is_closed());
                if self.pings.len() >= MAX_PENDING_PINGS {
                    let _ = result.send(Err(anyhow!("too many pending pings")));
                    return;
                }
                let mut p = PendingPing {
                    started: Instant::now(),
                    sent: Instant::now(),
                    disco,
                    txid: rand::random(),
                    result,
                };
                self.send_ping(&mut p).await;
                self.pings.push(p);
                if disco {
                    self.advertise().await;
                }
            }
            Command::Drain(tx) => self.drains.push(tx),
        }
    }
    fn status(&self) -> RuntimeStatus {
        let mut peers = self
            .peers
            .values()
            .map(|peer| {
                let (handshake_age, tx_bytes, rx_bytes, _, _) = peer.tunnel.stats();
                PeerStatus {
                    public_key: PeerKey(peer.key),
                    address: protocol::tc_addr_for_key(&peer.key),
                    direct_endpoint: peer
                        .direct
                        .filter(|(_, when)| when.elapsed() < Duration::from_secs(15))
                        .map(|(endpoint, _)| endpoint),
                    handshake_age,
                    tx_bytes: tx_bytes as u64,
                    rx_bytes: rx_bytes as u64,
                }
            })
            .collect::<Vec<_>>();
        peers.sort_by_key(|peer| peer.public_key);
        RuntimeStatus {
            address: self.local,
            public_key: self.key.public_key(),
            derp_region_id: self.region.region_id,
            active_tcp_connections: self
                .links
                .iter()
                .filter(|link| {
                    !matches!(
                        self.sockets.get::<tcp::Socket>(link.socket).state(),
                        State::Closed | State::TimeWait
                    )
                })
                .count(),
            peers,
        }
    }
    async fn send_ping(&mut self, ping: &mut PendingPing) {
        let Some(key) = self.server else {
            return;
        };
        ping.sent = Instant::now();
        if ping.disco {
            let mut data = vec![1, 0];
            data.extend_from_slice(&ping.txid);
            data.extend_from_slice(&self.key.public());
            if let Some(peer) = self.peers.get(&key)
                && let Ok(frame) = seal_disco(&self.key, &peer.disco_key, &data)
            {
                self.send_packet(key, frame).await;
            }
        } else {
            let data = protocol::encode_meow_ping(&self.key.public(), &self.key.discovery_key());
            let _ = self.relay.outgoing.try_send((key, data));
        }
    }
    async fn incoming(&mut self, key: [u8; 32], data: Vec<u8>, source: Option<SocketAddr>) {
        if protocol::is_meow_packet(&data) {
            if source.is_some() {
                return;
            }
            if let Some(config) = &self.config {
                if let Some((sender, disco)) = protocol::parse_meow_ping(&data)
                    && sender == key
                    && config.admission.permits(PeerKey(key))
                {
                    self.add_peer(key, disco);
                    if self.peers.contains_key(&key) {
                        let _ = self
                            .relay
                            .outgoing
                            .try_send((key, protocol::encode_meowed()));
                        self.advertise().await;
                    }
                }
            } else if Some(key) == self.server && protocol::is_meowed_packet(&data) {
                let mut i = 0;
                while i < self.pings.len() {
                    if !self.pings[i].disco {
                        let p = self.pings.remove(i);
                        let _ = p.result.send(Ok(PingResult {
                            latency: p.started.elapsed(),
                            endpoint: None,
                            derp_region_id: self.region.region_id,
                        }));
                    } else {
                        i += 1;
                    }
                }
            }
            return;
        }
        if data.starts_with(DISCO_MAGIC) {
            if self.relay_only {
                return;
            }
            self.disco_packet(key, &data, source).await;
            return;
        }
        if !self.peers.contains_key(&key) {
            return;
        }
        let mut buf = vec![0; 65536 + 128];
        let mut packet = data.as_slice();
        loop {
            let result = self.peers.get_mut(&key).unwrap().tunnel.decapsulate(
                source.map(|s| s.ip()),
                packet,
                &mut buf,
            );
            match result {
                TunnResult::WriteToNetwork(b) => {
                    let out = b.to_vec();
                    self.send_packet(key, out).await;
                }
                TunnResult::WriteToTunnelV6(b, _) => {
                    self.receive_ip(PeerKey(key), b);
                }
                TunnResult::Err(e) => {
                    tracing::trace!(?e, "WireGuard packet rejected");
                    break;
                }
                _ => break,
            }
            packet = &[];
        }
    }
    fn insert_link(
        &mut self,
        socket: tcp::Socket<'static>,
        flow: (IpEndpoint, IpEndpoint),
        peer: PeerKey,
        permit: OwnedSemaphorePermit,
        delivery: Delivery,
    ) {
        let slot = Arc::new(permit);
        let (inner, pipe) = tokio::io::duplex(BUFFER_SIZE);
        let app = Stream {
            inner,
            peer,
            _slot: slot.clone(),
        };
        self.links.push(Link {
            socket: self.sockets.add(socket),
            flow,
            pipe,
            tail: VecDeque::new(),
            pending: Some((app, delivery)),
            _slot: slot,
            write_closed: false,
            read_closed: false,
            started: Instant::now(),
        });
    }

    fn receive_ip(&mut self, peer: PeerKey, bytes: &[u8]) {
        let Ok(ip) = Ipv6Packet::new_checked(bytes) else {
            return;
        };
        let dest = ip.dst_addr();
        if ip.version() != 6
            || dest != self.local
            || ip.src_addr() != protocol::tc_addr_for_key(&peer.0)
            || ip.next_header() != IpProtocol::Tcp
        {
            return;
        }
        if self.config.is_some() {
            let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else {
                return;
            };
            // Validate ports, flags, options and checksum before reserving any resources.
            let Ok(tcp) = TcpRepr::parse(
                &tcp,
                &ip.src_addr().into(),
                &dest.into(),
                &ChecksumCapabilities::default(),
            ) else {
                return;
            };
            if tcp.control == TcpControl::Syn && tcp.ack_number.is_none() {
                let flow = (
                    IpEndpoint::new(dest.into(), tcp.dst_port),
                    IpEndpoint::new(ip.src_addr().into(), tcp.src_port),
                );
                if !self.links.iter().any(|l| l.flow == flow)
                    && let Some(queue) = self.listeners.get(&tcp.dst_port).cloned()
                    && let Ok(permit) = queue.clone().try_reserve_owned()
                    && let Ok(slot) = self.slots.clone().try_acquire_owned()
                {
                    let mut socket = new_socket();
                    if socket.listen(flow.0).is_ok() {
                        self.insert_link(
                            socket,
                            flow,
                            peer,
                            slot,
                            Delivery::Accept { queue, permit },
                        );
                    }
                }
            }
        }
        // Missing listener or full queue: smoltcp sees an unclaimed SYN and sends RST.
        let packet = bytes.to_vec();
        self.device.incoming.push_back(packet);
    }
    async fn send_packet(&self, key: [u8; 32], packet: Vec<u8>) {
        if let Some((endpoint, when)) = self.peers.get(&key).and_then(|p| p.direct)
            && when.elapsed() < Duration::from_secs(15)
            && self.send_udp(&packet, endpoint).await.is_ok()
        {
            return;
        }
        // DERP is best effort. Never block the actor on a congested relay queue;
        // TCP/WireGuard retransmit dropped packets.
        let _ = self.relay.outgoing.try_send((key, packet));
    }
    fn poll_tcp(&mut self, now: SmolInstant) {
        // smoltcp emits the final handshake ACK on egress. Commit delivery
        // (or abort) after processing the SYN-ACK and before sending that ACK.
        self.poll_ingress(now);
        self.poll_links();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
    }
    fn poll_ingress(&mut self, now: SmolInstant) {
        while !self.device.incoming.is_empty() {
            self.iface
                .poll_ingress_single(now, &mut self.device, &mut self.sockets);
        }
    }
    async fn tick(&mut self) {
        self.listeners.retain(|_, tx| !tx.is_closed());
        let now = SmolInstant::from_millis(self.start.elapsed().as_millis() as i64);
        self.poll_tcp(now);
        while let Some(packet) = self.device.outgoing.pop_front() {
            if packet.len() < 40 {
                continue;
            }
            let target = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap());
            let key = self.server.or_else(|| {
                self.peers
                    .keys()
                    .find(|k| protocol::tc_addr_for_key(k) == target)
                    .copied()
            });
            if let Some(key) = key {
                let mut buf = vec![0; 65536 + 128];
                if let TunnResult::WriteToNetwork(b) = self
                    .peers
                    .get_mut(&key)
                    .unwrap()
                    .tunnel
                    .encapsulate(&packet, &mut buf)
                {
                    self.send_packet(key, b.to_vec()).await;
                }
            }
        }
        if self.last_timers.elapsed() >= Duration::from_millis(250) {
            self.last_timers = Instant::now();
            for key in self.peers.keys().copied().collect::<Vec<_>>() {
                let mut buf = vec![0; 65536 + 128];
                if let TunnResult::WriteToNetwork(b) = self
                    .peers
                    .get_mut(&key)
                    .unwrap()
                    .tunnel
                    .update_timers(&mut buf)
                {
                    self.send_packet(key, b.to_vec()).await;
                }
            }
            let mut pending = std::mem::take(&mut self.pings);
            for mut p in pending.drain(..) {
                if p.result.is_closed() {
                    continue;
                }
                if p.started.elapsed() > Duration::from_secs(10) {
                    let _ = p.result.send(Err(anyhow!("ping timed out")));
                    continue;
                }
                if p.sent.elapsed() >= Duration::from_secs(1) {
                    self.send_ping(&mut p).await;
                }
                self.pings.push(p);
            }
            self.probes
                .retain(|_, (_, _, t)| t.elapsed() < Duration::from_secs(10));
        }
        if self.last_advertise.elapsed() > Duration::from_secs(5) {
            self.advertise().await;
            self.send_stun().await;
        }
        if !self.drains.is_empty()
            && self.links.iter().all(|l| {
                matches!(
                    self.sockets.get::<tcp::Socket>(l.socket).state(),
                    State::Closed | State::TimeWait | State::FinWait2
                )
            })
            && self.device.outgoing.is_empty()
        {
            for tx in self.drains.drain(..) {
                let _ = tx.send(());
            }
        }
    }
    fn poll_links(&mut self) {
        let mut cx = Context::from_waker(futures_util::task::noop_waker_ref());
        let mut remove = Vec::new();
        for (index, link) in self.links.iter_mut().enumerate() {
            let socket = self.sockets.get_mut::<tcp::Socket>(link.socket);
            // A RST in SYN-RECEIVED returns a passive socket to LISTEN.
            // Its claim belongs to one SYN, not the next peer on this port.
            if link.pending.is_some()
                && (socket.state() == State::Listen
                    || socket.state() != State::Closed
                        && (socket.local_endpoint(), socket.remote_endpoint())
                            != (Some(link.flow.0), Some(link.flow.1)))
            {
                remove.push(index);
                continue;
            }
            if let Some((_, delivery)) = &link.pending
                && socket.state() != State::Closed
                && (delivery.cancelled() || link.started.elapsed() > Duration::from_secs(20))
            {
                socket.abort();
                continue;
            }
            if matches!(socket.state(), State::Established | State::CloseWait)
                && let Some((stream, delivery)) = link.pending.take()
            {
                let delivered = match delivery {
                    Delivery::Dial(tx) => tx.send(Ok(stream)).is_ok(),
                    // The actor is the only sender. Return this reservation then
                    // use try_send so a concurrent receiver drop is observable.
                    Delivery::Accept { permit, .. } => permit.release().try_send(stream).is_ok(),
                };
                if !delivered {
                    link.read_closed = true;
                    socket.abort();
                    continue;
                }
            }
            if socket.can_send() && !link.write_closed && link.pending.is_none() {
                let available = (socket.send_capacity() - socket.send_queue()).min(16384);
                let mut data = vec![0; available];
                let mut buf = ReadBuf::new(&mut data);
                match Pin::new(&mut link.pipe).poll_read(&mut cx, &mut buf) {
                    Poll::Ready(Ok(())) if buf.filled().is_empty() => {
                        link.write_closed = true;
                        socket.close();
                    }
                    Poll::Ready(Ok(())) => {
                        let _ = socket.send_slice(buf.filled());
                    }
                    Poll::Ready(Err(_)) => {
                        socket.abort();
                    }
                    Poll::Pending => {}
                }
            }
            if socket.can_recv() && link.pending.is_none() {
                let _ =
                    socket.recv(
                        |data| match Pin::new(&mut link.pipe).poll_write(&mut cx, data) {
                            Poll::Ready(Ok(n)) => (n, ()),
                            Poll::Ready(Err(_)) => {
                                link.read_closed = true;
                                (data.len(), ())
                            }
                            Poll::Pending => (0, ()),
                        },
                    );
            }
            // smoltcp clears the receive ring when TIME-WAIT expires, even
            // when the application is backpressured. Keep only the unread tail.
            if socket.state() == State::TimeWait && socket.can_recv() && !link.read_closed {
                let mut tail = vec![0; socket.recv_queue()];
                socket.recv_slice(&mut tail).expect("readable TCP ring");
                link.tail = tail.into();
            }
            if !link.tail.is_empty() {
                match Pin::new(&mut link.pipe).poll_write(&mut cx, link.tail.as_slices().0) {
                    Poll::Ready(Ok(n)) => {
                        link.tail.drain(..n);
                    }
                    Poll::Ready(Err(_)) => {
                        link.read_closed = true;
                        link.tail.clear();
                    }
                    Poll::Pending => {}
                }
            }
            if !socket.may_recv()
                && link.tail.is_empty()
                && !link.read_closed
                && link.pending.is_none()
                && Pin::new(&mut link.pipe).poll_shutdown(&mut cx).is_ready()
            {
                link.read_closed = true;
            }
            // The TCP close handshake can finish while received bytes are
            // still queued behind a full application pipe. Preserve them until
            // the application drains them (or drops its read side).
            if socket.state() == State::Closed
                && (link.pending.is_some()
                    || link.read_closed
                    || (!socket.can_recv() && link.tail.is_empty()))
            {
                if let Some((_, Delivery::Dial(result))) = link.pending.take() {
                    let _ = result.send(Err(Error::ConnectionRefused));
                }
                remove.push(index);
            }
        }
        for index in remove.into_iter().rev() {
            let link = self.links.swap_remove(index);
            self.sockets.remove(link.socket);
        }
    }
    async fn advertise(&mut self) {
        self.last_advertise = Instant::now();
        if self.relay_only {
            return;
        }
        let payload = protocol::encode_call_me_maybe(&self.endpoints);
        let keys = self.peers.keys().copied().collect::<Vec<_>>();
        for key in keys {
            let peer = &self.peers[&key];
            if let Ok(packet) = seal_disco(&self.key, &peer.disco_key, &payload) {
                let _ = self.relay.outgoing.try_send((key, packet));
            }
            let candidates = peer.candidates.clone();
            for endpoint in candidates {
                self.probe(key, endpoint).await;
            }
        }
    }
    async fn probe(&mut self, key: [u8; 32], endpoint: SocketAddr) {
        if !usable_endpoint(endpoint) {
            return;
        }
        let txid: [u8; 12] = rand::random();
        let mut data = vec![1, 0];
        data.extend_from_slice(&txid);
        data.extend_from_slice(&self.key.public());
        if let Some(peer) = self.peers.get(&key)
            && let Ok(packet) = seal_disco(&self.key, &peer.disco_key, &data)
            && self.probes.len() < 4096
        {
            self.probes.insert(txid, (key, endpoint, Instant::now()));
            let _ = self.send_udp(&packet, endpoint).await;
        }
    }
    async fn disco_packet(&mut self, key: [u8; 32], packet: &[u8], source: Option<SocketAddr>) {
        let Some(peer) = self.peers.get(&key) else {
            return;
        };
        if packet.len() < 78 || packet[6..38] != peer.disco_key {
            return;
        }
        let Ok((_, data)) = open_disco(&self.key, packet) else {
            return;
        };
        if data.len() < 2 || data[1] != 0 || source.is_some_and(|s| !usable_endpoint(s)) {
            return;
        }
        match data[0] {
            1 if data.len() >= 14 => {
                let mut pong = vec![2, 0];
                pong.extend_from_slice(&data[2..14]);
                let endpoint =
                    source.unwrap_or_else(|| SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0));
                pong.extend_from_slice(&ip16(endpoint.ip()));
                pong.extend_from_slice(&endpoint.port().to_be_bytes());
                if let Ok(frame) = seal_disco(&self.key, &peer.disco_key, &pong) {
                    if let Some(src) = source {
                        let _ = self.send_udp(&frame, src).await;
                    } else {
                        let _ = self.relay.outgoing.try_send((key, frame));
                    }
                }
                // Responding to a ping is not enough to trust its source. Probe it
                // ourselves to establish bidirectional reachability.
                if let Some(src) = source
                    && remember_endpoint(&mut self.peers.get_mut(&key).unwrap().candidates, src)
                {
                    self.probe(key, src).await;
                }
            }
            2 if data.len() >= 32 => {
                let txid: [u8; 12] = data[2..14].try_into().unwrap();
                if let Some((expected, endpoint, sent)) = self.probes.get(&txid)
                    && *expected == key
                    && source == Some(*endpoint)
                    && sent.elapsed() < Duration::from_secs(10)
                {
                    let endpoint = *endpoint;
                    self.probes.remove(&txid);
                    self.peers.get_mut(&key).unwrap().direct = Some((endpoint, Instant::now()));
                }
                if let Some(index) = self.pings.iter().position(|p| p.disco && p.txid == txid) {
                    let p = self.pings.remove(index);
                    let _ = p.result.send(Ok(PingResult {
                        latency: p.started.elapsed(),
                        endpoint: source,
                        derp_region_id: self.region.region_id,
                    }));
                }
            }
            3 if source.is_none() && (data.len() - 2).is_multiple_of(18) => {
                let announced = protocol::parse_call_me_maybe(&data);
                let mut endpoints = Vec::new();
                for endpoint in announced.take(MAX_CANDIDATES) {
                    remember_endpoint(&mut endpoints, endpoint);
                }
                self.peers.get_mut(&key).unwrap().candidates = endpoints.clone();
                for endpoint in endpoints {
                    self.probe(key, endpoint).await;
                }
            }
            _ => {}
        }
    }
    async fn udp_packet(&mut self, data: &[u8], source: SocketAddr) {
        if self.relay_only {
            return;
        }
        if data.len() >= 20
            && data[0..2] == [1, 1]
            && data[4..8] == [0x21, 0x12, 0xa4, 0x42]
            && data[8..20] == self.stun_txid
        {
            if let Some(endpoint) = parse_stun(data)
                && remember_endpoint(&mut self.endpoints, endpoint)
            {
                self.last_advertise = Instant::now() - Duration::from_secs(60);
            }
            return;
        }
        if data.starts_with(DISCO_MAGIC) && data.len() >= 38 {
            if let Some(key) = self
                .peers
                .values()
                .find(|p| p.disco_key == data[6..38])
                .map(|p| p.key)
            {
                self.incoming(key, data.to_vec(), Some(source)).await;
            }
        } else {
            let keys = self
                .peers
                .iter()
                .filter(|(_, p)| {
                    p.direct.is_some_and(|(ep, _)| ep == source) || p.candidates.contains(&source)
                })
                .map(|(k, _)| *k)
                .collect::<Vec<_>>();
            // DERP-authenticated registration bounds this trial set. BoringTun
            // verifies the WireGuard MAC and peer identity before yielding IP.
            for key in keys {
                self.incoming(key, data.to_vec(), Some(source)).await;
            }
        }
    }
    async fn send_stun(&self) {
        if self.relay_only {
            return;
        }
        let mut packet = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
        packet.extend_from_slice(&self.stun_txid);
        for node in self.region.nodes.iter().take(3) {
            let Some((host, port)) = node.stun_target() else {
                continue;
            };
            // Only known relay nodes are queried; DNS resolution occurs outside
            // the packet actor and never involves the secret tailcat address.
            let udp = self.udp.clone();
            let host = host.to_string();
            let packet = packet.clone();
            tokio::spawn(async move {
                if let Ok(Ok(mut ips)) = tokio::time::timeout(
                    Duration::from_secs(2),
                    tokio::net::lookup_host((host.as_str(), port)),
                )
                .await
                    && let Some(addr) = ips.find(SocketAddr::is_ipv4)
                {
                    let _ = udp.send_to(&packet, addr).await;
                }
            });
        }
    }

    async fn send_udp(&self, data: &[u8], endpoint: SocketAddr) -> std::io::Result<usize> {
        if endpoint.is_ipv4() {
            self.udp.send_to(data, endpoint).await
        } else if let Some(socket) = &self.udp6 {
            socket.send_to(data, endpoint).await
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "IPv6 is unavailable",
            ))
        }
    }
}

fn usable_endpoint(endpoint: SocketAddr) -> bool {
    let ip = match endpoint.ip() {
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(ip)),
        ip => ip,
    };
    endpoint.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && ip != IpAddr::V4(Ipv4Addr::BROADCAST)
}

/// Retain recent authenticated endpoint candidates, including NAT rebinding,
/// without letting an untrusted peer grow a per-peer vector without limit.
fn remember_endpoint(endpoints: &mut Vec<SocketAddr>, endpoint: SocketAddr) -> bool {
    if !usable_endpoint(endpoint) || endpoints.contains(&endpoint) {
        return false;
    }
    if endpoints.len() == MAX_CANDIDATES {
        endpoints.remove(0);
    }
    endpoints.push(endpoint);
    true
}

fn configure_udp_receive_buffer(socket: &UdpSocket) -> std::io::Result<()> {
    let socket = socket2::SockRef::from(socket);
    // Preserve larger defaults. The OS may clamp this request or account for
    // buffer space differently, so do not require an exact reported size.
    if socket.recv_buffer_size()? < UDP_RECEIVE_BUFFER_SIZE {
        socket.set_recv_buffer_size(UDP_RECEIVE_BUFFER_SIZE)?;
    }
    Ok(())
}

fn bind_udp6(port: u16) -> std::io::Result<UdpSocket> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    socket.set_only_v6(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port).into())?;
    UdpSocket::from_std(socket.into())
}

fn new_socket() -> tcp::Socket<'static> {
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; TCP_RX]),
        tcp::SocketBuffer::new(vec![0; TCP_TX]),
    );
    socket.set_congestion_control(tcp::CongestionControl::Cubic);
    socket.set_nagle_enabled(false);
    socket.set_ack_delay(None);
    socket.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
    socket
}
fn ip16(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
        IpAddr::V6(ip) => ip.octets(),
    }
}
fn parse_stun(data: &[u8]) -> Option<SocketAddr> {
    let mut offset = 20;
    let length = 20 + u16::from_be_bytes([*data.get(2)?, *data.get(3)?]) as usize;
    if length > data.len() {
        return None;
    }
    while offset + 4 <= length {
        let kind = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let size = u16::from_be_bytes([data[offset + 2], data[offset + 3]]) as usize;
        offset += 4;
        let b = data.get(offset..offset + size)?;
        if kind == 0x20 && size >= 8 && b[1] == 1 {
            let port = u16::from_be_bytes([b[2], b[3]]) ^ 0x2112;
            let ip = Ipv4Addr::new(b[4] ^ 0x21, b[5] ^ 0x12, b[6] ^ 0xa4, b[7] ^ 0x42);
            return Some(SocketAddr::new(ip.into(), port));
        }
        offset += (size + 3) & !3;
    }
    None
}

#[derive(Default)]
struct PacketDevice {
    incoming: VecDeque<Vec<u8>>,
    outgoing: VecDeque<Vec<u8>>,
}
struct ReceiveToken(Vec<u8>);
struct TransmitToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl RxToken for ReceiveToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl TxToken for TransmitToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0; len];
        let result = f(&mut buf);
        self.0.push_back(buf);
        result
    }
}
impl Device for PacketDevice {
    type RxToken<'a> = ReceiveToken;
    type TxToken<'a> = TransmitToken<'a>;
    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.incoming
            .pop_front()
            .map(|p| (ReceiveToken(p), TransmitToken(&mut self.outgoing)))
    }
    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TransmitToken(&mut self.outgoing))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1280;
        c.max_burst_size = Some(64);
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Address, Admission, Client, ClientConfig, Server};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn syn_packet(source: Ipv6Addr, destination: Ipv6Addr, source_port: u16) -> Vec<u8> {
        let mut bytes = vec![0; 60];
        let mut ip = Ipv6Packet::new_unchecked(bytes.as_mut_slice());
        ip.set_version(6);
        ip.set_payload_len(20);
        ip.set_next_header(IpProtocol::Tcp);
        ip.set_hop_limit(64);
        ip.set_src_addr(source);
        ip.set_dst_addr(destination);
        let mut tcp = TcpPacket::new_unchecked(&mut bytes[40..]);
        tcp.set_src_port(source_port);
        tcp.set_dst_port(1234);
        tcp.set_header_len(20);
        tcp.set_syn(true);
        tcp.set_window_len(65535);
        tcp.fill_checksum(&source.into(), &destination.into());
        bytes
    }

    // Advance real smoltcp stacks without scheduling the endpoint tasks. This
    // places cancellation exactly between SYN-ACK and the final ACK, and lets
    // the TIME-WAIT clock advance without a wall-clock sleep.
    async fn pending_tcp() -> (
        Actor,
        Actor,
        Listener,
        oneshot::Receiver<crate::Result<Stream>>,
    ) {
        let (region, _relay) = derp::start_local_relay().await.unwrap();
        let (mut client, _c) = Actor::new(Identity::generate(), region.clone(), None, None, true)
            .await
            .unwrap();
        let (mut server, _s) = Actor::new(
            Identity::generate(),
            region,
            Some(ServerConfig::default()),
            None,
            true,
        )
        .await
        .unwrap();
        client.server = Some(server.key.public());
        let (result, listener) = oneshot::channel();
        server.command(Command::Listen { port: 1234, result }).await;
        let (result, dial) = oneshot::channel();
        client.command(Command::Dial { port: 1234, result }).await;
        forward(&mut client, &mut server, 1);
        forward(&mut server, &mut client, 2);
        assert_eq!(
            server
                .sockets
                .get::<tcp::Socket>(server.links[0].socket)
                .state(),
            State::SynReceived
        );
        (client, server, listener.await.unwrap().unwrap(), dial)
    }

    fn forward(from: &mut Actor, to: &mut Actor, ms: i64) {
        from.poll_tcp(SmolInstant::from_millis(ms));
        while let Some(packet) = from.device.outgoing.pop_front() {
            to.receive_ip(from.key.public_key(), &packet);
        }
    }

    #[tokio::test]
    async fn cancelled_syn_ack_never_reaches_accept_or_pins_a_listening_slot() {
        let (mut client, mut server, mut listener, dial) = pending_tcp().await;
        client.poll_ingress(SmolInstant::from_millis(3));
        assert_eq!(
            client
                .sockets
                .get::<tcp::Socket>(client.links[0].socket)
                .state(),
            State::Established
        );
        drop(dial);
        forward(&mut client, &mut server, 3);
        forward(&mut server, &mut client, 4);
        assert!(listener.incoming.try_recv().is_err());
        assert_eq!(server.slots.available_permits(), MAX_CONNECTIONS);
        // A reset passive socket must never be reused with its old identity.
        client.key = Identity::generate();
        client.local = protocol::tc_addr_for_key(&client.key.public());
        client
            .iface
            .update_ip_addrs(|ips| ips[0] = IpCidr::new(client.local.into(), 128));
        let (result, mut dial) = oneshot::channel();
        client.command(Command::Dial { port: 1234, result }).await;
        forward(&mut client, &mut server, 5);
        forward(&mut server, &mut client, 6);
        forward(&mut client, &mut server, 7);
        forward(&mut server, &mut client, 8);
        assert!(dial.try_recv().unwrap().is_ok());
        assert_eq!(
            listener.incoming.try_recv().unwrap().peer_key(),
            client.key.public_key()
        );
    }

    #[tokio::test]
    async fn cancelled_listener_discards_in_flight_data_and_releases_capacity() {
        let (mut client, mut server, listener, mut dial) = pending_tcp().await;
        forward(&mut client, &mut server, 3);
        let mut stream = dial.try_recv().unwrap().unwrap();
        stream.write_all(b"in flight").await.unwrap();
        forward(&mut client, &mut server, 4);
        server.poll_ingress(SmolInstant::from_millis(5));
        assert!(
            server
                .sockets
                .get::<tcp::Socket>(server.links[0].socket)
                .can_recv()
        );
        drop(listener);
        forward(&mut server, &mut client, 5);
        forward(&mut server, &mut client, 6);
        assert_eq!(server.slots.available_permits(), MAX_CONNECTIONS);
    }

    #[tokio::test]
    async fn active_closer_keeps_the_response_after_time_wait_expires() {
        let (mut client, mut server, mut listener, mut dial) = pending_tcp().await;
        forward(&mut client, &mut server, 3);
        let mut app = dial.try_recv().unwrap().unwrap();
        app.shutdown().await.unwrap();
        forward(&mut client, &mut server, 4);
        forward(&mut server, &mut client, 5);
        let mut peer = listener.incoming.try_recv().unwrap();
        let payload = vec![42; BUFFER_SIZE + BUFFER_SIZE / 2];
        peer.write_all(&payload[..BUFFER_SIZE]).await.unwrap();
        for ms in 6..50 {
            forward(&mut server, &mut client, ms);
            forward(&mut client, &mut server, ms);
        }
        peer.write_all(&payload[BUFFER_SIZE..]).await.unwrap();
        peer.shutdown().await.unwrap();
        for ms in 50..120 {
            forward(&mut server, &mut client, ms);
            forward(&mut client, &mut server, ms);
        }
        assert_eq!(
            client
                .sockets
                .get::<tcp::Socket>(client.links[0].socket)
                .state(),
            State::TimeWait
        );
        client.poll_tcp(SmolInstant::from_secs(12));
        let mut reply = vec![0; BUFFER_SIZE];
        app.read_exact(&mut reply).await.unwrap();
        client.poll_tcp(SmolInstant::from_secs(13));
        app.read_to_end(&mut reply).await.unwrap();
        assert!(reply == payload, "truncated reply: {} bytes", reply.len());
    }

    #[tokio::test]
    async fn invalid_syns_allocate_nothing_and_pending_flows_are_deduplicated() {
        let (region, _relay) = derp::start_local_relay().await.unwrap();
        let (mut actor, _handle) = Actor::new(
            Identity::generate(),
            region,
            Some(ServerConfig::default()),
            None,
            false,
        )
        .await
        .unwrap();
        let (tx, rx) = mpsc::channel(ACCEPT_BACKLOG);
        actor.listeners.insert(1234, tx);
        let peer = Identity::generate().public_key();
        let source = protocol::tc_addr_for_key(&peer.0);
        let valid = syn_packet(source, actor.local, 4321);
        let mut checksum = valid.clone();
        checksum[56] ^= 1;
        let mut header = valid.clone();
        header[52] = 0;
        let mut payload = valid.clone();
        payload[5] = 40;
        let mut flags = valid.clone();
        flags[53] |= 4;
        TcpPacket::new_unchecked(&mut flags[40..])
            .fill_checksum(&source.into(), &actor.local.into());
        let mut options = valid.clone();
        options.resize(64, 0);
        options[5] = 24;
        options[52] = 0x60;
        options[60..].copy_from_slice(&[2, 1, 0, 0]);
        TcpPacket::new_unchecked(&mut options[40..])
            .fill_checksum(&source.into(), &actor.local.into());
        for malformed in [
            checksum,
            header,
            payload,
            flags,
            options,
            vec![],
            valid[..30].to_vec(),
        ] {
            actor.receive_ip(peer, &malformed);
            assert!(actor.links.is_empty());
        }
        actor.receive_ip(Identity::generate().public_key(), &valid);
        assert_eq!(rx.capacity(), ACCEPT_BACKLOG);
        for _ in 0..10 {
            actor.receive_ip(peer, &valid);
        }
        assert_eq!(actor.links.len(), 1);
        assert_eq!(rx.capacity(), ACCEPT_BACKLOG - 1);
        actor.receive_ip(peer, &syn_packet(source, actor.local, 4322));
        assert_eq!(actor.links.len(), 2);
    }

    #[test]
    fn endpoint_learning_is_bounded_and_rejects_invalid_destinations() {
        let mut endpoints = Vec::new();
        for port in 1..=200 {
            assert!(remember_endpoint(
                &mut endpoints,
                SocketAddr::from(([127, 0, 0, 1], port))
            ));
        }
        assert_eq!(endpoints.len(), MAX_CANDIDATES);
        assert_eq!(endpoints.last().unwrap().port(), 200);
        let latest = *endpoints.last().unwrap();
        assert!(!remember_endpoint(&mut endpoints, latest));
        for invalid in [
            "0.0.0.0:1",
            "255.255.255.255:1",
            "224.0.0.1:1",
            "127.0.0.1:0",
            "[::]:1",
            "[ff02::1]:1",
            "[::ffff:255.255.255.255]:1",
        ] {
            assert!(
                !remember_endpoint(&mut endpoints, invalid.parse().unwrap()),
                "{invalid}"
            );
        }
        assert_eq!(endpoints.len(), MAX_CANDIDATES);
    }

    #[tokio::test]
    async fn full_relay_queue_cannot_stall_meow_or_close() {
        let (region, _relay) = derp::start_local_relay().await.unwrap();
        let (mut actor, _handle) = Actor::new(
            Identity::generate(),
            region,
            Some(ServerConfig {
                admission: Admission::Any,
                ..Default::default()
            }),
            None,
            false,
        )
        .await
        .unwrap();
        let peer = Identity::generate();
        actor.add_peer(peer.public(), peer.discovery_key());
        actor.server = Some(peer.public());
        let (outgoing, _receiver) = mpsc::channel(1);
        outgoing.try_send((peer.public(), vec![])).unwrap();
        actor.relay.outgoing = outgoing;
        let (result, _received) = oneshot::channel();
        let mut ping = PendingPing {
            started: Instant::now(),
            sent: Instant::now(),
            disco: false,
            txid: [0; 12],
            result,
        };
        tokio::time::timeout(Duration::from_millis(200), actor.send_ping(&mut ping))
            .await
            .expect("full relay queue stalled ping");
        let mut meow = b"meow\x01".to_vec();
        meow.extend_from_slice(&peer.public());
        meow.extend_from_slice(&peer.discovery_key());
        tokio::time::timeout(
            Duration::from_millis(200),
            actor.incoming(peer.public(), meow, None),
        )
        .await
        .expect("full relay queue stalled peer registration");
        actor.cancel.cancel();
        tokio::time::timeout(Duration::from_millis(200), actor.run())
            .await
            .expect("actor failed to close");
    }

    #[tokio::test]
    async fn pending_pings_are_bounded_and_cancellation_reclaims_capacity() {
        let (region, _relay) = derp::start_local_relay().await.unwrap();
        let (mut actor, _handle) = Actor::new(Identity::generate(), region, None, None, false)
            .await
            .unwrap();
        let mut receivers = Vec::new();
        for _ in 0..MAX_PENDING_PINGS {
            let (result, received) = oneshot::channel();
            actor
                .command(Command::Ping {
                    disco: false,
                    result,
                })
                .await;
            receivers.push(received);
        }
        assert_eq!(actor.pings.len(), MAX_PENDING_PINGS);
        let (result, received) = oneshot::channel();
        actor
            .command(Command::Ping {
                disco: false,
                result,
            })
            .await;
        assert!(
            received
                .await
                .unwrap()
                .unwrap_err()
                .to_string()
                .contains("too many")
        );
        receivers.clear();
        let (result, received) = oneshot::channel();
        actor
            .command(Command::Ping {
                disco: false,
                result,
            })
            .await;
        assert_eq!(actor.pings.len(), 1);
        drop(received);
        actor.last_timers = Instant::now() - Duration::from_millis(251);
        actor.tick().await;
        assert!(actor.pings.is_empty());
        let (result, received) = oneshot::channel();
        drop(received);
        actor
            .command(Command::Ping {
                disco: false,
                result,
            })
            .await;
        assert!(actor.pings.is_empty());
    }

    #[tokio::test]
    async fn direct_path_requires_authenticated_pong_from_probed_endpoint() {
        let (region, _relay) = derp::start_local_relay().await.unwrap();
        let (mut actor, _handle) = Actor::new(
            Identity::generate(),
            region,
            Some(ServerConfig::default()),
            None,
            false,
        )
        .await
        .unwrap();
        let peer = Identity::generate();
        actor.add_peer(peer.public(), peer.discovery_key());
        let endpoint: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let txid = [42; 12];
        actor
            .probes
            .insert(txid, (peer.public(), endpoint, Instant::now()));
        let mut pong = vec![2, 0];
        pong.extend_from_slice(&txid);
        pong.extend_from_slice(&[0; 18]);
        let encrypted = seal_disco(&peer, &actor.key.discovery_key(), &pong).unwrap();
        actor
            .disco_packet(
                peer.public(),
                &encrypted,
                Some("127.0.0.1:12346".parse().unwrap()),
            )
            .await;
        assert!(actor.peers[&peer.public()].direct.is_none());
        assert!(actor.probes.contains_key(&txid));
        actor
            .disco_packet(peer.public(), &encrypted, Some(endpoint))
            .await;
        assert_eq!(actor.peers[&peer.public()].direct.unwrap().0, endpoint);
    }

    #[test]
    fn disco_authentication_and_key_separation() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        assert_ne!(alice.public(), alice.discovery_key());
        let mut packet = seal_disco(&alice, &bob.discovery_key(), b"hello").unwrap();
        assert_eq!(open_disco(&bob, &packet).unwrap().1, b"hello");
        *packet.last_mut().unwrap() ^= 1;
        assert!(open_disco(&bob, &packet).is_err());
    }

    #[tokio::test]
    async fn native_transfer_preserves_half_close_and_discovers_direct_path() {
        tokio::time::timeout(Duration::from_secs(30), async {
            let (region, _relay) = derp::start_local_relay().await.unwrap();
            let server = Server::start(ServerConfig {
                region: Some(region),
                admission: Admission::Any,
                ..Default::default()
            })
            .await
            .unwrap();
            let mut listener = server.listen(1234).await.unwrap();
            let echo = tokio::spawn(async move {
                let mut stream = listener.accept().await.unwrap();
                let mut request = Vec::new();
                stream.read_to_end(&mut request).await.unwrap();
                stream.write_all(&request).await.unwrap();
                stream.shutdown().await.unwrap();
            });
            let client = Client::connect(ClientConfig::new(server.address()).approve_embedded())
                .await
                .unwrap();
            let mut stream = client.dial(1234).await.unwrap();
            let payload: Vec<u8> = (0..2 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, payload);
            echo.await.unwrap();
            client.drain_tcp(Duration::from_secs(3)).await.unwrap();
            let mut direct = false;
            for _ in 0..20 {
                if client.disco_ping().await.unwrap().endpoint.is_some() {
                    direct = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(direct, "localhost peers should establish a direct UDP path");
            let status = client.status().await.unwrap();
            assert_eq!(status.public_key, client.public_key());
            assert_eq!(status.peers.len(), 1);
            assert_eq!(status.peers[0].public_key, server.public_key());
            assert!(status.peers[0].tx_bytes > 0 && status.peers[0].rx_bytes > 0);
            assert!(status.peers[0].handshake_age.is_some());
            assert!(status.peers[0].direct_endpoint.is_some());
            let status = server.status().await.unwrap();
            assert_eq!(status.address, server.addr());
            assert!(status.peers[0].tx_bytes > 0 && status.peers[0].rx_bytes > 0);
            client.close().await;
            server.close().await;
        })
        .await
        .expect("native transfer timed out");
    }

    #[tokio::test]
    async fn closed_tcp_retains_received_data_until_application_reads() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let (region, _relay) = derp::start_local_relay().await.unwrap();
            let server = Server::start(ServerConfig {
                region: Some(region),
                admission: Admission::Any,
                ..Default::default()
            })
            .await
            .unwrap();
            let mut listener = server.listen(1234).await.unwrap();
            let client = Client::connect(ClientConfig::new(server.address()).approve_embedded())
                .await
                .unwrap();
            let mut stream = client.dial(1234).await.unwrap();
            let mut peer = listener.accept().await.unwrap();
            // More than one application buffer, so unread bytes remain in the
            // TCP receive queue until after its close handshake completes.
            let payload = vec![37; BUFFER_SIZE + BUFFER_SIZE / 2];
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();
            client.drain_tcp(Duration::from_secs(5)).await.unwrap();
            peer.shutdown().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            client.drain_tcp(Duration::from_secs(5)).await.unwrap();
            let mut received = Vec::new();
            peer.read_to_end(&mut received).await.unwrap();
            assert_eq!(received.len(), payload.len(), "received data was truncated");
            assert!(received == payload, "received data was corrupted");
            client.close().await;
            server.close().await;
        })
        .await
        .expect("deferred-read half-close test timed out");
    }

    #[tokio::test]
    async fn allowlist_rejects_unknown_identity() {
        let (region, _relay) = derp::start_local_relay().await.unwrap();
        let allowed = Identity::generate();
        let server = Server::start(ServerConfig {
            region: Some(region),
            admission: Admission::Only([allowed.public_key()].into()),
            ..Default::default()
        })
        .await
        .unwrap();
        let rejected = tokio::time::timeout(
            Duration::from_millis(500),
            Client::connect(ClientConfig::new(server.address()).approve_embedded()),
        )
        .await;
        assert!(
            rejected.is_err(),
            "unauthorized peer received meow acknowledgement"
        );
        let mut config = ClientConfig::new(server.address()).approve_embedded();
        config.identity = allowed;
        let client = Client::connect(config).await.unwrap();
        client.close().await;
        server.close().await;
    }

    #[tokio::test]
    async fn incomplete_address_is_an_error_without_network_access() {
        let info = ConnInfo::for_key(&Identity::generate());
        assert!(Address::parse_allowing_no_psk(&info.addr().unwrap()).is_err());
    }
}
