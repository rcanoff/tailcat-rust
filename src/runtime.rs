// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// Adapted from spullara/tailcat-rs b24e19b; see THIRD_PARTY_NOTICES.md.
//! Native runtime. One task owns the WireGuard peers and userspace TCP stack.
//! Application streams are bounded duplex pipes; TCP FIN is propagated independently
//! in each direction, and drain waits for outstanding packets before shutdown.
use crate::{
    Error, Listener, Path, PeerKey, PresharedKey, ServerConfig, Stream, TcpBufferSize, UdpMode,
    admission::Policy,
    derp,
    discovery::{
        Candidates, MAX_CANDIDATES, Network, PROBE_TTL, Paths, ProbeBudget, Route, allowed_endpoint,
    },
    listener::Queue,
    protocol::{self, ConnInfo, DISCO_MAGIC, Identity, Region, open_disco, seal_disco},
    stream::{PipeReady, StreamControl, limits::MAX_CONNECTIONS},
};
use boringtun::noise::{Packet, Tunn, TunnResult};
use smoltcp::{
    iface::{Config, Interface, PollResult, SocketHandle, SocketSet},
    phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{self, State},
    time::Instant as SmolInstant,
    wire::{
        HardwareAddress, IpCidr, IpEndpoint, IpProtocol, Ipv6Packet, TcpControl, TcpPacket,
        TcpRepr, TcpSeqNumber,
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
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
};
use tokio_util::sync::CancellationToken;

const TUNNEL_TICK: Duration = Duration::from_millis(250);
const IDLE_PROBE: smoltcp::time::Duration = smoltcp::time::Duration::from_secs(25);
const MAX_PEERS: usize = 1024;
const REGISTRATION_TTL: Duration = Duration::from_secs(180);
const ACCEPT_BACKLOG: usize = 16;
const DEFAULT_PEER_STREAMS: usize = ACCEPT_BACKLOG / 2;
const PASSIVE_OPEN_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_TIMEOUT: smoltcp::time::Duration = smoltcp::time::Duration::from_secs(60);
// Match smoltcp's TIME-WAIT. Fall back to the full socket when the cache is full.
const CLOSE_DELAY: Duration = Duration::from_secs(10);
const MAX_TIME_WAIT: usize = 1024;
const MAX_PENDING_PINGS: usize = 128;
// The reference DERP server queues 32 frames per destination. Aim for
// half that per TCP millisecond: adjacent bursts can arrive back to back.
const RELAY_BURST: usize = 16;

/// A discovery round trip. This does not establish a TCP connection.
#[derive(Debug, Clone)]
pub struct PingResult {
    /// Elapsed time, including any discovery retries.
    pub latency: Duration,
    /// Source of a direct UDP reply, or None for a relayed reply.
    pub endpoint: Option<SocketAddr>,
    /// Selected relay region, even if the reply took a direct path.
    pub derp_region_id: i64,
}

/// A consistent snapshot taken by the task that owns the network stack.
#[derive(Debug, Clone)]
pub struct RuntimeStatus {
    /// This endpoint's virtual IPv6 address, not a local interface address.
    pub address: Ipv6Addr,
    /// Public identity of this endpoint.
    pub public_key: PeerKey,
    /// Region used for relay traffic and discovery.
    pub derp_region_id: i64,
    /// Local UDP port, or None when using only the relay.
    pub udp_port: Option<u16>,
    /// Connections in progress or still open, excluding TIME-WAIT.
    pub active_tcp_connections: usize,
    /// Slots free for a new stream. Unread data and retained handles can hold slots.
    pub available_tcp_slots: usize,
    /// Registered peers, ordered by public key. Registration is not a service health check.
    pub peers: Vec<PeerStatus>,
}

/// Recently observed routes and counters for one registered identity.
/// This includes network addresses; treat diagnostic output as private.
#[derive(Debug, Clone)]
pub struct PeerStatus {
    /// Identity associated with this registration.
    pub public_key: PeerKey,
    /// Virtual IPv6 address derived from the peer's public key.
    pub address: Ipv6Addr,
    /// Recently verified UDP destination, or None when using the relay.
    pub direct_endpoint: Option<SocketAddr>,
    /// Time since the current tunnel's last handshake, if established.
    pub handshake_age: Option<Duration>,
    /// Stream slots held by this identity, including pending and unread streams.
    pub tcp_streams: usize,
    /// Sent byte count reported by the current tunnel, not application acknowledgements.
    pub tx_bytes: u64,
    /// Received byte count reported by the current tunnel.
    pub rx_bytes: u64,
}

pub(crate) struct Handle {
    pub(crate) commands: mpsc::Sender<Command>,
    cancel: CancellationToken,
    paths: Paths,
    task: Option<tokio::task::JoinHandle<crate::Result<()>>>,
}
impl Handle {
    pub(crate) fn path(&self, peer: PeerKey) -> Option<Path> {
        if self.commands.is_closed() || self.cancel.is_cancelled() {
            return None;
        }
        self.paths.get(peer)
    }
    pub(crate) async fn status(&self) -> crate::Result<RuntimeStatus> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::Status(tx))
            .await
            .map_err(|_| Error::Closed)?;
        rx.await.map_err(|_| Error::Closed)
    }
    pub(crate) async fn drain(&self, timeout: Duration) -> crate::Result<()> {
        tokio::time::timeout(timeout, async {
            let (tx, rx) = oneshot::channel();
            self.commands
                .send(Command::Drain(tx))
                .await
                .map_err(|_| Error::Closed)?;
            let mut flushed = rx.await.map_err(|_| Error::Closed)?;
            flushed.changed().await.map_err(|_| Error::Closed)?;
            *flushed.borrow()
        })
        .await
        .map_err(|_| Error::TimedOut)?
    }
    pub(crate) async fn network_changed(&self) -> crate::Result<()> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::NetworkChanged(tx))
            .await
            .map_err(|_| Error::Closed)?;
        rx.await.map_err(|_| Error::Closed)?
    }
    pub(crate) async fn close(mut self) -> crate::Result<()> {
        self.cancel.cancel();
        self.task
            .take()
            .expect("running endpoint")
            .await
            .map_err(|_| Error::Closed)?
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

pub(crate) enum Command {
    NetworkChanged(oneshot::Sender<crate::Result<()>>),
    Access {
        peer: PeerKey,
        allow: bool,
        done: oneshot::Sender<()>,
    },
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
        result: oneshot::Sender<crate::Result<PingResult>>,
    },
    Drain(oneshot::Sender<watch::Receiver<crate::Result<()>>>),
}
enum Delivery {
    Dial(oneshot::Sender<crate::Result<Stream>>),
    Accept {
        queue: mpsc::Sender<Stream>,
        permit: mpsc::OwnedPermit<Stream>,
    },
}
impl Delivery {
    fn timeout(&self) -> Duration {
        match self {
            Self::Accept { .. } => PASSIVE_OPEN_TIMEOUT,
            Self::Dial(_) => Duration::from_secs(20),
        }
    }
    fn cancelled(&mut self, cx: &mut Context<'_>) -> bool {
        match self {
            // poll_closed may yield on Tokio's cooperative budget before it
            // checks the channel. A slot that's already free must be reusable.
            Self::Dial(tx) => tx.is_closed() || tx.poll_closed(cx).is_ready(),
            Self::Accept { queue, .. } => queue.is_closed(),
        }
    }
}

struct Link {
    socket: SocketHandle,
    peer: PeerKey,
    // A listening smoltcp socket has no remote endpoint until it accepts its
    // SYN. Remember the intended flow now to deduplicate retransmissions.
    flow: (IpEndpoint, IpEndpoint),
    // Highest sequence sent, and the peer's last bounded (RCV.NXT, advertised window).
    sent_end: Option<TcpSeqNumber>,
    peer_window: Option<(TcpSeqNumber, u16)>,
    pipe: Stream,
    tail: VecDeque<u8>,
    pending: Option<(Stream, Delivery)>,
    _slot: Arc<OwnedSemaphorePermit>,
    write_closed: bool,
    read_closed: bool,
    started: Instant,
    detached: Option<(SmolInstant, usize)>,
    received_fin: bool,
    control: StreamControl,
    recover_by: Option<Instant>,
    recovery_packet: Option<(usize, usize, bool)>,
    idle_reply: Option<(TcpSeqNumber, TcpSeqNumber)>,
    retried_syn: bool,
}

struct TimeWait {
    expires: Instant,
    ack: Vec<u8>,
}

struct Peer {
    key: [u8; 32],
    disco_key: [u8; 32],
    grant: Arc<derp::RelayPermit>,
    tunnel: Tunn,
    verified: bool,
    probe_budget: ProbeBudget,
    // Keep the latest relay announcement dormant until the tunnel is proven.
    candidates: Candidates,
    last_seen: tokio::time::Instant,
}
impl Peer {
    fn confirm_tunnel(&mut self) -> bool {
        self.last_seen = tokio::time::Instant::now();
        !std::mem::replace(&mut self.verified, true)
    }
}

struct Probe {
    txid: [u8; 12],
    sent: Instant,
    // Evidence from a ping naming this node, only for this transaction.
    node_bound: bool,
}

enum DiscoSource {
    Relay([u8; 32]),
    Udp(SocketAddr),
}

struct PendingPing {
    started: Instant,
    sent: Instant,
    disco: bool,
    // Only an actual discovery request, not its initial handshake, can go unanswered.
    txid: Option<[u8; 12]>,
    result: oneshot::Sender<crate::Result<PingResult>>,
}

pub(crate) struct Actor {
    key: Identity,
    local: Ipv6Addr,
    region: Region,
    policy: Option<Policy>,
    server: Option<[u8; 32]>,
    preshared_key: Option<PresharedKey>,
    max_streams_per_peer: usize,
    block_local_probes: bool,
    peers: HashMap<[u8; 32], Peer>,
    device: PacketDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp_buffer_size: TcpBufferSize,
    links: Vec<Link>,
    time_wait: HashMap<(IpEndpoint, IpEndpoint), TimeWait>,
    ready: Arc<PipeReady>,
    scratch: Vec<u8>,
    slots: Arc<Semaphore>,
    streams: Vec<StreamControl>,
    paths: Paths,
    commands: mpsc::Receiver<Command>,
    listeners: HashMap<u16, Queue>,
    cancel: CancellationToken,
    relay: derp::DerpConnection,
    network: Network,
    next_port: u16,
    start: Instant,
    last_timers: Instant,
    next_idle_probe: SmolInstant,
    relay_refill: SmolInstant,
    relay_budget: usize,
    last_advertise: Instant,
    pings: Vec<PendingPing>,
    // At most one live challenge per registered node and destination.
    probes: HashMap<([u8; 32], SocketAddr), Probe>,
    drain: Option<watch::Sender<crate::Result<()>>>,
    last_stun: Instant,
    last_registration: Instant,
    recovery_timeout: Duration,
    bind_retry: Option<(Instant, u8)>,
}
impl Actor {
    pub(crate) async fn start(
        key: Identity,
        region: Region,
        config: Option<ServerConfig>,
        server: Option<ConnInfo>,
        route: Route,
        recovery_timeout: Option<Duration>,
        tcp_buffer_size: TcpBufferSize,
    ) -> crate::Result<Handle> {
        let (mut actor, mut handle) =
            Self::new(key, region, config, server, route, tcp_buffer_size).await?;
        if let Some(timeout) = recovery_timeout {
            actor.recovery_timeout = actor.recovery_timeout.min(timeout);
        }
        handle.task = Some(tokio::spawn(async move { actor.run().await }));
        Ok(handle)
    }

    async fn new(
        key: Identity,
        region: Region,
        config: Option<ServerConfig>,
        mut server: Option<ConnInfo>,
        route: Route,
        tcp_buffer_size: TcpBufferSize,
    ) -> crate::Result<(Self, Handle)> {
        let relay = derp::connect(&key, &region, config.is_some(), route.proxy).await?;
        let network = Network::bind(route.udp).await?;
        let paths = Paths::default();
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
            .map_err(|_| Error::NetworkUnavailable)?;
        let (tx, commands) = mpsc::channel(128);
        let cancel = CancellationToken::new();
        let max_streams_per_peer = config
            .as_ref()
            .and_then(|c| c.max_streams_per_peer)
            .map_or(DEFAULT_PEER_STREAMS, |limit| {
                limit.get().min(MAX_CONNECTIONS)
            });
        let (policy, preshared_key) = match config {
            Some(c) => (Some(Policy::from(c.admission)), c.preshared_key),
            None => (None, server.as_mut().and_then(|s| s.preshared_key.take())),
        };
        let mut actor = Self {
            key,
            local,
            region,
            paths: paths.clone(),
            slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            server: server.as_ref().map(|s| s.server_public),
            preshared_key,
            policy,
            max_streams_per_peer,
            block_local_probes: route.block_local_probes,
            streams: Vec::new(),
            peers: HashMap::new(),
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            tcp_buffer_size,
            links: vec![],
            time_wait: HashMap::new(),
            ready: Arc::default(),
            scratch: vec![0; 65536 + 128],
            commands,
            listeners: HashMap::new(),
            cancel: cancel.clone(),
            relay,
            network,
            next_port: rand::random::<u16>() | 0x8000,
            bind_retry: None,
            start: Instant::now(),
            last_timers: Instant::now(),
            next_idle_probe: SmolInstant::from_millis(0) + IDLE_PROBE,
            relay_refill: SmolInstant::ZERO,
            relay_budget: 0,
            last_advertise: Instant::now() - Duration::from_secs(60),
            pings: vec![],
            probes: HashMap::new(),
            drain: None,
            last_stun: Instant::now() - Duration::from_secs(60),
            last_registration: Instant::now() - Duration::from_secs(2),
            recovery_timeout: Duration::from_secs(60),
        };
        if let Some(info) = server {
            actor
                .add_peer(info.server_public, info.server_disco_public.unwrap())
                .await;
        }
        Ok((
            actor,
            Handle {
                commands: tx,
                paths,
                cancel,
                task: None,
            },
        ))
    }
    async fn add_peer(&mut self, key: [u8; 32], disco_key: [u8; 32]) {
        let now = tokio::time::Instant::now();
        if let Some(peer) = self.peers.get_mut(&key) {
            if peer.verified && peer.disco_key == disco_key {
                peer.last_seen = now;
            }
            return;
        }
        if key == [0; 32]
            || disco_key == [0; 32]
            || key == disco_key
            || self.peers.keys().any(|other| other[..10] == key[..10])
        {
            return;
        }
        if self.peers.len() == MAX_PEERS {
            // A relay registration alone cannot reserve a position. Even on
            // rebind, do not displace streams waiting for a fresh handshake.
            let oldest = self
                .peers
                .values()
                .filter(|peer| {
                    let id = PeerKey(peer.key);
                    (!peer.verified
                        || now.duration_since(peer.last_seen) >= REGISTRATION_TTL
                            && peer
                                .tunnel
                                .time_since_last_handshake()
                                .is_none_or(|age| age >= REGISTRATION_TTL))
                        && self.held_streams(id) == 0
                })
                .min_by_key(|peer| (peer.verified, peer.last_seen));
            let Some(peer) = oldest else { return };
            self.retire_peer(PeerKey(peer.key)).await;
        }
        let index = (self.peers.len() + 1) as u32;
        let tunnel = fresh_tunnel(&self.key, key, self.preshared_key.as_ref(), index);
        self.paths.set(PeerKey(key), None);
        self.peers.insert(
            key,
            Peer {
                key,
                disco_key,
                grant: Arc::default(),
                tunnel,
                verified: false,
                probe_budget: ProbeBudget::default(),
                candidates: Candidates::default(),
                last_seen: now,
            },
        );
    }
    async fn run(&mut self) -> crate::Result<()> {
        let cancel = self.cancel.clone();
        let result = tokio::select! {
            biased;
            _=cancel.cancelled()=>Ok(()),
            result=self.drive()=>result,
        };
        self.commands.close();
        let reason = if result.is_err() {
            std::io::ErrorKind::NetworkUnreachable
        } else {
            std::io::ErrorKind::ConnectionAborted
        };
        for stream in self.streams.drain(..) {
            stream.abort(reason);
        }
        for queue in self.listeners.values() {
            queue.discard_invalid();
        }
        if result.is_ok() {
            self.finish_tcp().await;
        }
        self.relay.shutdown().await;
        self.network.lookups.shutdown().await;
        result
    }
    async fn finish_tcp(&mut self) {
        // Cancellation wins over pipe readiness. There may never be another
        // tick to send a FIN, or to ACK the peer's FIN if we already sent ours.
        for link in &self.links {
            let socket = self.sockets.get_mut::<tcp::Socket>(link.socket);
            if socket.is_active() {
                socket.abort();
            }
        }
        if !self.links.is_empty() {
            self.iface
                .poll_egress(self.tcp_now(), &mut self.device, &mut self.sockets);
        }
        // Normal traffic can retransmit on a full queue. Resets get one turn,
        // with a single deadline for making room and flushing the final batch.
        let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
        if self.relay.outgoing.capacity() < self.device.outgoing.len() {
            self.relay.flush_until(deadline).await;
        }
        self.send_tcp_packets();
        // A retired link can still have its final ACK queued on the relay.
        self.relay.flush_until(deadline).await;
    }
    fn tcp_now(&self) -> SmolInstant {
        SmolInstant::from_millis(self.start.elapsed().as_millis() as i64)
    }

    fn next_deadline(&mut self) -> Option<Instant> {
        let mut next = self.bind_retry.map(|(at, _)| at);
        let mut schedule = |at| next = Some(next.map_or(at, |n| n.min(at)));
        if !self.peers.is_empty() || !self.pings.is_empty() {
            // BoringTun requires periodic maintenance; share its cadence with
            // peer registration, liveness probes, and discovery expiry.
            schedule(self.last_timers + TUNNEL_TICK);
        }
        if self.network.v4.is_some() {
            schedule(self.last_stun + Duration::from_secs(25));
        }
        if !self.links.is_empty() {
            let now = self.tcp_now();
            if let Some(mut at) = self.iface.poll_at(now, &self.sockets) {
                // Unsent data is immediately due. Don't spin waiting for credit.
                if self.relay_budget == 0 {
                    at = at.max(self.relay_refill);
                }
                schedule(self.start + Duration::from_millis(at.total_millis().max(0) as u64));
            }
            for link in &self.links {
                if let Some((_, delivery)) = &link.pending {
                    schedule(link.started + delivery.timeout());
                }
                if let Some(at) = link.recover_by {
                    schedule(at);
                }
            }
        }
        next
    }
    async fn drive(&mut self) -> crate::Result<()> {
        let ready = self.ready.clone();
        let size = if self.network.mode == UdpMode::Disabled {
            0
        } else {
            65536
        };
        let mut udp_buf = vec![0; size];
        let mut udp6_buf = vec![0; size];
        let outgoing = self.relay.outgoing.clone();
        self.tick().await;
        loop {
            let deadline = self.next_deadline();
            tokio::select! {
                Some(command) = self.commands.recv() => self.command(command).await,
                // Reserve without blocking the actor: incoming frames, revocation
                // and shutdown must still run if the relay is backpressured.
                permit = outgoing.reserve(), if self.drain_ready() => {
                    let permit = permit.map_err(|_| Error::RelayUnavailable)?;
                    if let Some(done) = self.drain.take() {
                        self.relay.writes.drain(permit, done);
                    }
                }
                packet = self.relay.incoming.recv() => {
                    match packet {Some((key,data))=>self.incoming(key,&data,None).await,None=>return Err(Error::RelayUnavailable)}
                }
                Some(Ok(Some(target))) = self.network.lookups.join_next(), if !self.network.lookups.is_empty() => self.network.request(target),
                packet = Network::recv(&self.network.v4,&mut udp_buf) => {
                    if let Ok((n,source)) = packet { self.udp_packet(&udp_buf[..n],source).await; }
                }
                packet=Network::recv(&self.network.v6,&mut udp6_buf)=>{
                    if let Ok((n,source)) = packet { self.udp_packet(&udp6_buf[..n],source).await; }
                }
                _ = ready.0.notified() => {}
                _ = async {
                    match deadline {
                        Some(at)=>tokio::time::sleep_until(at.into()).await,
                        None=>std::future::pending().await,
                    }
                }=>{}
            }
            self.tick().await;
        }
    }
    // When a verified node leaves, a pending pong must not become attributable
    // just because its discovery key now appears unique.
    fn cancel_peer_probes(&mut self, key: [u8; 32], disco_key: [u8; 32]) {
        self.probes.retain(|(id, _), probe| {
            *id != key && (probe.node_bound || self.peers[id].disco_key != disco_key)
        });
    }
    // Authorization is independent of the lifetime of a peer registration.
    async fn retire_peer(&mut self, peer: PeerKey) {
        let retired = self.peers.remove(&peer.0);
        self.paths.remove(peer);
        let address = protocol::tc_addr_for_key(&peer.0);
        self.time_wait
            .retain(|(_, remote), _| remote.addr != address.into());
        // Invalidate application handles first, even if TCP has already retired.
        self.streams.retain(|stream| {
            if stream.peer == peer {
                stream.abort(std::io::ErrorKind::PermissionDenied);
                false
            } else {
                stream.live()
            }
        });
        for queue in self.listeners.values() {
            queue.discard_invalid();
        }
        self.links.retain(|link| {
            if link.peer == peer {
                self.sockets.remove(link.socket);
                false
            } else {
                true
            }
        });
        if let Some(retired) = retired {
            if retired.verified {
                self.cancel_peer_probes(retired.key, retired.disco_key);
            }
            retired.grant.invalidate().await;
        }
    }
    async fn rebind(&mut self) -> crate::Result<()> {
        self.probes.clear();
        for (index, peer) in self.peers.values_mut().enumerate() {
            self.paths.set(PeerKey(peer.key), None);
            peer.candidates = Candidates::default();
            peer.verified = false;
            // Delayed packets from an old network must not prove recovery,
            // even for an idle tunnel with no TCP links.
            peer.tunnel = fresh_tunnel(
                &self.key,
                peer.key,
                self.preshared_key.as_ref(),
                (index + 1) as u32,
            );
        }
        // A second wake must not extend an existing recovery deadline. Active
        // TCP keepalives test each flow; no application payload is resubmitted.
        let now = Instant::now();
        for link in &mut self.links {
            let socket = self.sockets.get_mut::<tcp::Socket>(link.socket);
            if !matches!(socket.state(), State::Closed | State::TimeWait) {
                link.recover_by.get_or_insert(now + self.recovery_timeout);
                link.recovery_packet = None;
                link.idle_reply = None;
                socket.set_keep_alive(Some(smoltcp::time::Duration::from_millis(500)));
            }
        }
        self.relay.refresh();
        self.network.lookups.shutdown().await;
        self.bind_network(0).await
    }
    async fn bind_network(&mut self, attempt: u8) -> crate::Result<()> {
        let mode = self.network.mode;
        match Network::bind(mode).await {
            Ok(network) => {
                self.network = network;
                self.bind_retry = None;
                self.last_stun = Instant::now() - Duration::from_secs(60);
                self.last_advertise = self.last_stun;
                Ok(())
            }
            Err(error) => {
                // A wake can precede usable local interfaces. Keep the relay
                // usable and retry locally without extending any flow deadline.
                self.network = Network::empty(mode);
                self.bind_retry = (attempt < 7).then(|| {
                    (
                        Instant::now() + Duration::from_millis(100 << attempt),
                        attempt + 1,
                    )
                });
                Err(error)
            }
        }
    }
    // A restarted or rebound server can forget our registration and tunnel.
    // Retry those handshakes, never the application.
    fn retry_registration(&mut self, key: [u8; 32]) {
        if self.last_registration.elapsed() < Duration::from_secs(2) {
            return;
        }
        self.last_registration = Instant::now();
        self.paths.set(PeerKey(key), None);
        self.send_relay(
            key,
            protocol::encode_meow_ping(&self.key.public(), &self.key.discovery_key()),
        );
        let mut buf = [0; 256];
        if let TunnResult::WriteToNetwork(frame) = self
            .peers
            .get_mut(&key)
            .unwrap()
            .tunnel
            .format_handshake_initiation(&mut buf, false)
        {
            self.send_relay(key, frame.to_vec());
        }
    }
    fn dial_address(&self, mut port: u16) -> IpEndpoint {
        while self.links.iter().any(|link| link.flow.0.port == port)
            || self.time_wait.keys().any(|(local, _)| local.port == port)
        {
            port = port.wrapping_add(1) | 0x8000;
        }
        IpEndpoint::new(self.local.into(), port)
    }
    // After a process restart the opposite endpoint can still own the old
    // tuple. Try one other port, only while the original SYN is unaccepted.
    // Retain the delivery channel, absolute dial deadline and capacity slot.
    fn retry_stalled_syns(&mut self, now: SmolInstant) {
        let mut retries = Vec::new();
        for (i, link) in self.links.iter().enumerate() {
            if link.retried_syn
                || link.started.elapsed() < Duration::from_secs(3)
                || !matches!(&link.pending,Some((_,Delivery::Dial(reply))) if !reply.is_closed())
                || self.sockets.get::<tcp::Socket>(link.socket).state() != State::SynSent
            {
                continue;
            }
            self.sockets.get_mut::<tcp::Socket>(link.socket).abort();
            retries.push(i);
        }
        if retries.is_empty() {
            return;
        }
        // Dispatch all resets before connect() clears the old tuples. This
        // round can also send deferred data or a FIN on an unrelated stream.
        let first = self.device.outgoing.len();
        self.iface
            .poll_egress(now, &mut self.device, &mut self.sockets);
        self.record_egress(first);
        for i in retries {
            // Use the opposite half of the ephemeral range, not a neighbor
            // that a previous instance likely allocated in the same burst.
            let local = self.dial_address(self.links[i].flow.0.port ^ 0x4000);
            let link = &mut self.links[i];
            self.sockets
                .get_mut::<tcp::Socket>(link.socket)
                .connect(self.iface.context(), link.flow.1, local)
                .expect("valid peer and fresh local port");
            link.flow.0 = local;
            link.sent_end = None;
            link.peer_window = None;
            link.retried_syn = true;
        }
    }
    async fn command(&mut self, command: Command) {
        match command {
            Command::NetworkChanged(done) => {
                let _ = done.send(self.rebind().await);
            }
            Command::Access { peer, allow, done } => {
                self.policy
                    .as_mut()
                    .expect("server-only command")
                    .set(peer, allow);
                if !allow {
                    self.retire_peer(peer).await;
                }
                let _ = done.send(());
            }
            Command::Listen { mut port, result } => {
                self.listeners.retain(|_, queue| !queue.tx.is_closed());
                if port == 0 {
                    port = (49152..=65535)
                        .find(|p| !self.listeners.contains_key(p))
                        .unwrap_or(0);
                }
                if port == 0 || self.listeners.contains_key(&port) {
                    let _ = result.send(Err(Error::PortInUse));
                    return;
                }
                let (queue, listener) = Queue::listen(port, ACCEPT_BACKLOG);
                self.listeners.insert(port, queue);
                let _ = result.send(Ok(listener));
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
                // The command and a cancelled dial's wake may both be ready.
                // Reap the cancelled slot before rejecting its replacement.
                if self.slots.available_permits() == 0 {
                    self.poll_tcp(self.tcp_now());
                }
                let Ok(slot) = self.slots.clone().try_acquire_owned() else {
                    let _ = result.send(Err(Error::Capacity));
                    return;
                };
                let peer = self.server.expect("dial is client-only");
                let target = IpEndpoint::new(protocol::tc_addr_for_key(&peer).into(), remote);
                let local = self.dial_address(self.next_port);
                self.next_port = local.port.wrapping_add(1) | 0x8000;
                let mut socket = new_socket(self.tcp_buffer_size);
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
                self.advertise();
            }
            Command::Ping { disco, result } => {
                if result.is_closed() {
                    return;
                }
                self.pings.retain(|ping| !ping.result.is_closed());
                if self.pings.len() >= MAX_PENDING_PINGS {
                    let _ = result.send(Err(Error::Capacity));
                    return;
                }
                let mut p = PendingPing {
                    started: Instant::now(),
                    sent: Instant::now(),
                    disco,
                    txid: None,
                    result,
                };
                self.send_ping(&mut p).await;
                self.pings.push(p);
                if disco {
                    self.advertise();
                }
            }
            Command::Drain(tx) => {
                // One signal per drain cycle, regardless of how many callers
                // time out or cancel while a TCP stream is still open.
                let drain = self.drain.get_or_insert_with(|| watch::Sender::new(Ok(())));
                let _ = tx.send(drain.subscribe());
            }
        }
    }
    fn held_streams(&self, peer: PeerKey) -> usize {
        // The global slot follows the stream even after TCP has retired.
        self.streams
            .iter()
            .filter(|s| s.peer == peer && s.live())
            .count()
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
                    direct_endpoint: self.paths.direct(PeerKey(peer.key)),
                    handshake_age,
                    tcp_streams: self.held_streams(PeerKey(peer.key)),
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
            udp_port: self
                .network
                .v4
                .as_ref()
                .and_then(|socket| socket.local_addr().ok())
                .map(|addr| addr.port()),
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
            available_tcp_slots: self.slots.available_permits(),
            peers,
        }
    }
    async fn send_ping(&mut self, ping: &mut PendingPing) {
        let Some(key) = self.server else {
            return;
        };
        ping.sent = Instant::now();
        if ping.disco {
            let Some(peer) = self.peers.get(&key) else {
                return;
            };
            if !peer.verified {
                ping.txid = None;
                self.retry_registration(key);
                return;
            }
            let mut data = vec![1, 0];
            let retry = ping.txid.is_some();
            data.extend_from_slice(ping.txid.get_or_insert_with(rand::random));
            data.extend_from_slice(&self.key.public());
            if let Ok(frame) = seal_disco(&self.key, &peer.disco_key, &data) {
                if retry && self.links.is_empty() {
                    self.retry_registration(key);
                }
                self.send_packet(key, frame);
            }
        } else {
            let data = protocol::encode_meow_ping(&self.key.public(), &self.key.discovery_key());
            self.send_relay(key, data);
        }
    }
    async fn incoming(&mut self, key: [u8; 32], data: &[u8], source: Option<SocketAddr>) {
        if protocol::is_meow_packet(data) {
            if source.is_some() {
                return;
            }
            if let Some(policy) = &self.policy {
                if let Some((sender, disco)) = protocol::parse_meow_ping(data)
                    && sender == key
                    && policy.permits(PeerKey(key))
                {
                    self.add_peer(key, disco).await;
                    if self.peers.contains_key(&key) {
                        self.send_relay(key, protocol::encode_meowed());
                    }
                }
            } else if Some(key) == self.server && protocol::is_meowed_packet(data) {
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
            if self.network.mode == UdpMode::Disabled {
                return;
            }
            self.disco_packet(DiscoSource::Relay(key), data);
            return;
        }
        // A server registration needs authenticated inbound transport. The
        // initiating client can authenticate its pinned server from BoringTun's
        // successful handshake response, without waiting for application data.
        let mut buf = std::mem::take(&mut self.scratch);
        let mut packet = data;
        let mut first_proof = false;
        while let Some(peer) = self.peers.get_mut(&key) {
            let result = peer
                .tunnel
                .decapsulate(source.map(|s| s.ip()), packet, &mut buf);
            match result {
                TunnResult::WriteToNetwork(b) => {
                    if !packet.is_empty() {
                        match Tunn::parse_incoming_packet(b) {
                            Ok(Packet::PacketData(_))
                                if self.server == Some(key)
                                    && matches!(
                                        Tunn::parse_incoming_packet(packet),
                                        Ok(Packet::HandshakeResponse(_))
                                    ) =>
                            {
                                first_proof = peer.confirm_tunnel();
                                // Give discovery a full retry interval after the response,
                                // even if the handshake itself consumed the previous one.
                                self.last_registration = Instant::now();
                            }
                            Ok(Packet::HandshakeResponse(_))
                                if source.is_none() && peer.verified =>
                            {
                                // A returning peer can have the same identity but a
                                // different socket. Answer on the relay, not its old path.
                                self.paths.set(PeerKey(key), None);
                                peer.verified = false;
                                peer.candidates = Candidates::default();
                                let disco_key = peer.disco_key;
                                self.cancel_peer_probes(key, disco_key);
                            }
                            _ => {}
                        }
                    }
                    self.send_packet(key, &*b);
                }
                TunnResult::WriteToTunnelV6(b, _) => {
                    first_proof = peer.confirm_tunnel();
                    self.receive_ip(PeerKey(key), b);
                    break;
                }
                // Done also covers a cookie reply and an empty queue flush.
                TunnResult::Done
                    if matches!(
                        Tunn::parse_incoming_packet(packet),
                        Ok(Packet::PacketData(_))
                    ) =>
                {
                    first_proof = peer.confirm_tunnel();
                    break;
                }
                TunnResult::Err(e) => {
                    tracing::trace!(?e, "WireGuard packet rejected");
                    break;
                }
                _ => break,
            }
            packet = &[];
        }
        self.scratch = buf;
        if first_proof && self.network.mode != UdpMode::Disabled {
            let payload = protocol::encode_call_me_maybe(&self.network.endpoints());
            self.advertise_to(key, &payload);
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
        let (app, pipe, control) = Stream::pair(peer, slot.clone());
        self.streams.retain(StreamControl::live);
        self.streams.push(control.clone());
        self.links.push(Link {
            peer,
            socket: self.sockets.add(socket),
            flow,
            sent_end: None,
            peer_window: None,
            pipe,
            tail: VecDeque::new(),
            pending: Some((app, delivery)),
            _slot: slot,
            write_closed: false,
            read_closed: false,
            received_fin: false,
            recovery_packet: None,
            idle_reply: None,
            retried_syn: false,
            started: Instant::now(),
            detached: None,
            control,
            recover_by: None,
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
        let flow = (
            IpEndpoint::new(dest.into(), tcp.dst_port),
            IpEndpoint::new(ip.src_addr().into(), tcp.src_port),
        );
        if let Some(closed) = self.time_wait.get_mut(&flow) {
            // Reuse only the stack's final ACK, never reply to a reset or
            // admit a new SYN on a tuple still in TIME-WAIT.
            if !matches!(tcp.control, TcpControl::Rst | TcpControl::Syn)
                && (tcp.control == TcpControl::Fin || !tcp.payload.is_empty())
            {
                let ack = TcpPacket::new_unchecked(&closed.ack[40..]);
                if tcp.seq_number + tcp.payload.len() + tcp.control.len() <= ack.ack_number()
                    && tcp.ack_number == Some(ack.seq_number())
                {
                    closed.expires = Instant::now() + CLOSE_DELAY;
                    self.device.outgoing.push_back(closed.ack.clone());
                }
            }
            return;
        }
        if !matches!(tcp.control, TcpControl::Rst | TcpControl::Syn)
            && let Some(ack) = tcp.ack_number
            && let Some(link) = self.links.iter_mut().find(|l| l.flow == flow)
        {
            let socket = self.sockets.get::<tcp::Socket>(link.socket);
            // The peer can constrain pure ACK placement only within this
            // flow's sent range. smoltcp alone advances the send queue.
            if let Some(end) = link.sent_end
                && ack <= end
                && link.peer_window.is_none_or(|(old, _)| ack >= old)
            {
                // smoltcp 0.14 loses the FIN retransmit timer on the third
                // duplicate ACK with no payload left (smoltcp-rs/smoltcp#1276).
                // FIN consumes one sequence number but isn't in send_queue().
                let fin_only = ack + 1 == end
                    && matches!(socket.state(), State::FinWait1 | State::Closing)
                    && socket.send_queue() == 0;
                let window = (ack, tcp.window_len);
                if fin_only && tcp.is_empty() && link.peer_window == Some(window) {
                    return;
                }
                if fin_only || ack >= end - socket.send_queue() {
                    link.peer_window = Some(window);
                }
            }
            if link.recover_by.is_some() {
                let idle = tcp.control == TcpControl::None
                    && tcp.payload.is_empty()
                    && link.idle_reply == Some((tcp.seq_number, ack));
                link.recovery_packet = Some((socket.send_queue(), socket.recv_queue(), idle));
            }
        }
        let opening =
            self.policy.is_some() && tcp.control == TcpControl::Syn && tcp.ack_number.is_none();
        if opening && !self.device.incoming.is_empty() {
            // A preceding RST can return a half-open socket to LISTEN.
            // Retire that reservation before admitting the next SYN;
            // smoltcp must not handshake it on the previous peer's slot.
            self.poll_tcp(self.tcp_now());
        }
        if opening
            && !self.links.iter().any(|l| l.flow == flow)
            && self.held_streams(peer) < self.max_streams_per_peer
            && let Some(queue) = self.listeners.get(&tcp.dst_port).map(|q| q.tx.clone())
            && let Ok(permit) = queue.clone().try_reserve_owned()
            && let Ok(slot) = self.slots.clone().try_acquire_owned()
        {
            let mut socket = new_socket(self.tcp_buffer_size);
            if socket.listen(flow.0).is_ok() {
                self.insert_link(socket, flow, peer, slot, Delivery::Accept { queue, permit });
            }
        }
        // Missing listener or full queue: smoltcp sees an unclaimed SYN and sends RST.
        let packet = bytes.to_vec();
        self.device.incoming.push_back(packet);
    }
    fn send_packet(&self, key: [u8; 32], packet: impl AsRef<[u8]> + Into<Vec<u8>>) {
        if let Some(endpoint) = self.paths.direct(PeerKey(key)) {
            if self.network.send(packet.as_ref(), endpoint) {
                return;
            }
            self.paths.set(PeerKey(key), None);
        }
        // DERP is best effort. Never block the actor on a congested relay queue;
        // TCP/WireGuard retransmit dropped packets.
        self.send_relay(key, packet.into());
    }
    fn send_relay(&self, key: [u8; 32], packet: Vec<u8>) {
        if let Ok(slot) = self.relay.outgoing.try_reserve() {
            slot.send(
                self.relay
                    .writes
                    .packet(key, packet, self.peers[&key].grant.clone()),
            );
        }
    }
    fn poll_tcp(&mut self, now: SmolInstant) {
        // smoltcp emits the final handshake ACK on egress. Commit delivery
        // (or abort) after processing the SYN-ACK and before sending that ACK.
        let first = self.device.outgoing.len();
        self.poll_ingress(now);
        let retire = self.poll_links(now);
        // smoltcp 0.14 expires even quiet, established sockets at timeout.
        // Arm one idle probe at a time: leaving a long periodic timer armed
        // would prevent network_changed() from requesting an immediate probe.
        if now >= self.next_idle_probe {
            self.next_idle_probe = now + IDLE_PROBE;
            for link in &self.links {
                let socket = self.sockets.get_mut::<tcp::Socket>(link.socket);
                if link.recover_by.is_none()
                    && link.detached.is_none()
                    && matches!(
                        socket.state(),
                        State::Established | State::CloseWait | State::FinWait2
                    )
                    && socket.send_queue() == 0
                {
                    // Enabling arms the first probe now; clearing the interval
                    // prevents dispatch from automatically rearming it.
                    socket.set_keep_alive(Some(IDLE_PROBE));
                    socket.set_keep_alive(None);
                }
            }
        }
        self.poll_egress(now, first, !retire.is_empty());
        // Keep aborted sockets alive through egress so the peer receives the
        // RST. Release their buffers and permits in this same actor turn.
        for index in retire.into_iter().rev() {
            let link = &self.links[index];
            if self.sockets.get::<tcp::Socket>(link.socket).state() == State::TimeWait
                && !self.time_wait.contains_key(&link.flow)
            {
                // smoltcp cannot detach its two payload rings. Save its final
                // ACK now, but keep the link while it holds unread bytes.
                if self.time_wait.len() == MAX_TIME_WAIT {
                    continue;
                }
                let Some(ack) = self.device.outgoing.range(first..).rev().find(|packet| {
                    let ip = Ipv6Packet::new_unchecked(packet.as_slice());
                    if ip.next_header() != IpProtocol::Tcp
                        || link.flow.1.addr != ip.dst_addr().into()
                    {
                        return false;
                    }
                    let tcp = TcpPacket::new_unchecked(ip.payload());
                    tcp.src_port() == link.flow.0.port
                        && tcp.dst_port() == link.flow.1.port
                        && tcp.ack()
                        && !tcp.fin()
                        && !tcp.rst()
                        && !tcp.syn()
                        && tcp.payload().is_empty()
                }) else {
                    continue;
                };
                self.time_wait.insert(
                    link.flow,
                    TimeWait {
                        expires: Instant::now() + CLOSE_DELAY,
                        ack: ack.clone(),
                    },
                );
                if !link.read_closed {
                    continue;
                }
            }
            let link = self.links.swap_remove(index);
            self.sockets.remove(link.socket);
        }
        self.record_egress(first);
    }
    fn record_egress(&mut self, first: usize) {
        for bytes in self.device.outgoing.range_mut(first..) {
            let mut ip = Ipv6Packet::new_unchecked(bytes.as_mut_slice());
            if ip.next_header() != IpProtocol::Tcp {
                continue;
            }
            let (src, dst) = (ip.src_addr().into(), ip.dst_addr().into());
            let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
            let local = IpEndpoint::new(src, tcp.src_port());
            let remote = IpEndpoint::new(dst, tcp.dst_port());
            if let Some(link) = self.links.iter_mut().find(|l| l.flow == (local, remote)) {
                // After crossed retransmissions smoltcp 0.14's send cursor
                // can be behind RCV.NXT. A scaled window can also close just
                // before that cursor. At zero only RCV.NXT is acceptable
                // (RFC 9293 §3.10.7.4). Fix only SEQ on pure ACKs.
                if tcp.segment_len() == 0 {
                    if let Some((next, window)) = link.peer_window
                        && (window == 0 || tcp.seq_number() < next)
                        && tcp.ack()
                        && !tcp.rst()
                        && tcp.seq_number() != next
                    {
                        tcp.set_seq_number(next);
                        tcp.fill_checksum(&src, &dst);
                    }
                    continue;
                }
                // FIN also occupies sequence space.
                let end = tcp.seq_number() + tcp.segment_len();
                link.sent_end = Some(link.sent_end.map_or(end, |last| last.max(end)));
                // A keepalive uses SND.NXT-1 and one zero byte. Only its
                // exact in-window response proves an idle flow recovered.
                if link.recover_by.is_some()
                    && tcp.payload_mut() == [0]
                    && tcp.ack()
                    && self.sockets.get::<tcp::Socket>(link.socket).send_queue() == 0
                {
                    link.idle_reply = Some((tcp.ack_number(), end));
                }
            }
        }
    }
    fn poll_ingress(&mut self, now: SmolInstant) {
        while !self.device.incoming.is_empty() {
            self.iface
                .poll_ingress_single(now, &mut self.device, &mut self.sockets);
        }
    }
    fn poll_egress(&mut self, now: SmolInstant, first: usize, mut retiring: bool) {
        self.iface.poll_maintenance(now);
        if now >= self.relay_refill {
            self.relay_refill = now + smoltcp::time::Duration::from_millis(1);
            self.relay_budget = RELAY_BURST;
        }
        // Count ingress replies too. Stop only between complete socket rounds
        // for fairness, and always allow a retiring socket its final ACK or RST.
        let limit = first + self.relay_budget;
        while retiring || self.device.outgoing.len() < limit {
            retiring = false;
            if self
                .iface
                .poll_egress(now, &mut self.device, &mut self.sockets)
                == PollResult::None
            {
                break;
            }
        }
        self.relay_budget = limit.saturating_sub(self.device.outgoing.len());
        // smoltcp dispatches all sockets together. Never pace a direct link
        // behind a relay, even if a server is using both paths.
        if self.relay_budget == 0
            && self.network.mode != UdpMode::Disabled
            && self
                .links
                .iter()
                .any(|link| self.paths.direct(link.peer).is_some())
        {
            self.iface.poll(now, &mut self.device, &mut self.sockets);
            self.relay_budget = RELAY_BURST;
        }
    }
    fn send_tcp_packets(&mut self) {
        let mut buf = std::mem::take(&mut self.scratch);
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
            if let Some(key) = key
                && let TunnResult::WriteToNetwork(b) = self
                    .peers
                    .get_mut(&key)
                    .unwrap()
                    .tunnel
                    .encapsulate(&packet, &mut buf)
            {
                self.send_packet(key, &*b);
            }
        }
        self.scratch = buf;
    }
    async fn tick(&mut self) {
        if let Some((at, attempt)) = self.bind_retry
            && at <= Instant::now()
        {
            let _ = self.bind_network(attempt).await;
        }
        self.listeners.retain(|_, q| !q.tx.is_closed());
        let now = self.tcp_now();
        self.poll_tcp(now);
        let timers_due = self.last_timers.elapsed() >= TUNNEL_TICK;
        if timers_due && self.server.is_some() {
            self.retry_stalled_syns(now);
        }
        self.send_tcp_packets();
        if timers_due {
            self.last_timers = Instant::now();
            self.time_wait
                .retain(|_, entry| entry.expires > self.last_timers);
            if let Some(key) = self.server
                && self.links.iter().any(|link| {
                    link.recover_by.is_some()
                        || (link.pending.is_some()
                            && link.started.elapsed() >= Duration::from_secs(1))
                })
            {
                self.retry_registration(key);
            }
            let mut updates = Vec::new();
            for (&key, peer) in &mut self.peers {
                if let TunnResult::WriteToNetwork(frame) =
                    peer.tunnel.update_timers(&mut self.scratch)
                {
                    updates.push((key, frame.to_vec()));
                }
            }
            for (key, frame) in updates {
                self.send_packet(key, frame);
            }
            let mut pending = std::mem::take(&mut self.pings);
            for mut p in pending.drain(..) {
                if p.result.is_closed() {
                    continue;
                }
                if p.started.elapsed() >= Duration::from_secs(10) {
                    let _ = p.result.send(Err(Error::DiscoveryFailed));
                    continue;
                }
                if p.sent.elapsed() >= Duration::from_secs(1) {
                    self.send_ping(&mut p).await;
                }
                self.pings.push(p);
            }
            self.probes
                .retain(|_, probe| probe.sent.elapsed() < PROBE_TTL);
        }
        if self.last_advertise.elapsed() > Duration::from_secs(5) {
            self.advertise();
        }
        if self.network.v4.is_some() && self.last_stun.elapsed() >= Duration::from_secs(25) {
            self.last_stun = Instant::now();
            self.network.resolve(&self.region);
        }
        self.drain.take_if(|signal| signal.is_closed());
    }
    fn drain_ready(&self) -> bool {
        self.drain
            .as_ref()
            .is_some_and(|signal| !signal.is_closed())
            && self.links.iter().all(|l| {
                matches!(
                    self.sockets.get::<tcp::Socket>(l.socket).state(),
                    State::Closed | State::TimeWait | State::FinWait2
                )
            })
            && self.device.outgoing.is_empty()
    }
    fn poll_links(&mut self, now: SmolInstant) -> Vec<usize> {
        let waker = futures_util::task::waker_ref(&self.ready);
        let mut cx = Context::from_waker(&waker);
        let mut remove = Vec::new();
        let mut discard_invalid = false;
        for (index, link) in self.links.iter_mut().enumerate() {
            let socket = self.sockets.get_mut::<tcp::Socket>(link.socket);
            // Only ACKs advancing our write extend an abandoned stream's
            // deadline. Inbound traffic alone must not pin the slot.
            if link.pending.is_none()
                && link.pipe.is_detached()
                && !matches!(socket.state(), State::TimeWait | State::Closed)
            {
                let (deadline, queued) = link.detached.get_or_insert((now + TCP_TIMEOUT, 0));
                if socket.send_queue() < *queued {
                    *deadline = now + TCP_TIMEOUT;
                } else if now >= *deadline {
                    socket.abort();
                    remove.push(index);
                    continue;
                }
            }
            let had_fin = link.received_fin;
            link.received_fin |= matches!(
                socket.state(),
                State::CloseWait | State::Closing | State::LastAck | State::TimeWait
            );
            // Inspect smoltcp after ingress, never declare recovery in the raw
            // packet parser. For an idle flow the authenticated post-wake
            // keepalive reply suffices; queued writes need actual TCP progress.
            if let Some((tx, rx, idle)) = link.recovery_packet.take()
                && !matches!(
                    socket.state(),
                    State::Closed | State::SynSent | State::SynReceived | State::Listen
                )
                && (socket.send_queue() < tx
                    || (tx == 0
                        && (idle || socket.recv_queue() > rx || link.received_fin && !had_fin)))
            {
                link.recover_by = None;
                socket.set_keep_alive(None);
            }
            let timed_out = link
                .recover_by
                .is_some_and(|deadline| Instant::now() >= deadline)
                || link
                    .pending
                    .as_ref()
                    .is_some_and(|(_, delivery)| link.started.elapsed() >= delivery.timeout());
            let reset = socket.state() == State::Closed
                && link.pending.is_none()
                && !link.received_fin
                && !link.read_closed;
            if timed_out || reset {
                socket.abort();
                link.control.abort(if timed_out {
                    std::io::ErrorKind::TimedOut
                } else {
                    std::io::ErrorKind::ConnectionReset
                });
                if let Some((_, Delivery::Dial(result))) = link.pending.take() {
                    let _ = result.send(Err(Error::TimedOut));
                }
                discard_invalid = true;
                remove.push(index);
                continue;
            }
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
            if let Some((_, delivery)) = &mut link.pending
                && socket.state() != State::Closed
                && delivery.cancelled(&mut cx)
            {
                socket.abort();
                remove.push(index);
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
                    remove.push(index);
                    continue;
                }
            }
            while socket.can_send() && !link.write_closed && link.pending.is_none() {
                // Move bytes directly from the application pipe into the TCP
                // transmit ring. Drain both halves of a wrapped ring and arm
                // the pipe waker before going back to sleep.
                let result = socket
                    .send(|data| {
                        let mut buf = ReadBuf::new(data);
                        let read = Pin::new(&mut link.pipe).poll_read(&mut cx, &mut buf);
                        let n = buf.filled().len();
                        (n, read.map_ok(|_| n))
                    })
                    .expect("writable TCP ring");
                match result {
                    Poll::Ready(Ok(0)) => {
                        link.write_closed = true;
                        socket.close();
                    }
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(_)) => {
                        socket.abort();
                        break;
                    }
                    Poll::Pending => break,
                }
            }
            if let Some((_, queued)) = &mut link.detached {
                *queued = socket.send_queue();
            }
            while socket.can_recv() && link.pending.is_none() {
                let progress = socket
                    .recv(
                        |data| match Pin::new(&mut link.pipe).poll_write(&mut cx, data) {
                            Poll::Ready(Ok(n)) => (n, n > 0),
                            Poll::Ready(Err(_)) => {
                                link.read_closed = true;
                                (data.len(), true)
                            }
                            Poll::Pending => (0, false),
                        },
                    )
                    .expect("readable TCP ring");
                if !progress {
                    break;
                }
            }
            // smoltcp clears the receive ring when TIME-WAIT expires, even
            // when the application is backpressured. Keep only the unread tail.
            if socket.state() == State::TimeWait && socket.can_recv() && !link.read_closed {
                let mut tail = vec![0; socket.recv_queue()];
                socket.recv_slice(&mut tail).expect("readable TCP ring");
                link.tail = tail.into();
            }
            while !link.tail.is_empty() {
                match Pin::new(&mut link.pipe).poll_write(&mut cx, link.tail.as_slices().0) {
                    Poll::Ready(Ok(n)) => {
                        link.tail.drain(..n);
                    }
                    Poll::Ready(Err(_)) => {
                        link.read_closed = true;
                        link.tail.clear();
                    }
                    Poll::Pending => break,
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
            if socket.state() == State::TimeWait
                && (!had_fin || link.read_closed && self.time_wait.contains_key(&link.flow))
            {
                remove.push(index);
                continue;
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
        if discard_invalid {
            for queue in self.listeners.values() {
                queue.discard_invalid();
            }
        }
        remove
    }
    fn advertise(&mut self) {
        self.last_advertise = Instant::now();
        if self.network.mode == UdpMode::Disabled {
            return;
        }
        let keys = self
            .peers
            .values()
            .filter(|peer| peer.verified)
            .map(|p| p.key)
            .collect::<Vec<_>>();
        if keys.is_empty() {
            return;
        }
        let payload = protocol::encode_call_me_maybe(&self.network.endpoints());
        for key in keys {
            self.advertise_to(key, &payload);
        }
    }
    fn advertise_to(&mut self, key: [u8; 32], payload: &[u8]) {
        let peer = &self.peers[&key];
        if let Ok(packet) = seal_disco(&self.key, &peer.disco_key, payload) {
            self.send_relay(key, packet);
        }
        let candidates = peer.candidates.addresses().collect::<Vec<_>>();
        for endpoint in candidates {
            self.probe(key, endpoint, false);
        }
    }
    fn probe(&mut self, key: [u8; 32], endpoint: SocketAddr, node_bound: bool) {
        if let Some(probe) = self.probes.get_mut(&(key, endpoint))
            && probe.sent.elapsed() < PROBE_TTL
        {
            probe.node_bound |= node_bound;
            return;
        }
        let peer = self.peers.get_mut(&key).expect("registered peer");
        if !peer.verified
            || self.probes.len() >= 4096
            || !allowed_endpoint(endpoint, self.block_local_probes)
            || !peer.probe_budget.try_take(tokio::time::Instant::now())
        {
            return;
        }
        let txid: [u8; 12] = rand::random();
        let mut data = vec![1, 0];
        data.extend_from_slice(&txid);
        data.extend_from_slice(&self.key.public());
        if let Ok(packet) = seal_disco(&self.key, &peer.disco_key, &data)
            && self.network.send(&packet, endpoint)
        {
            self.probes.insert(
                (key, endpoint),
                Probe {
                    txid,
                    sent: Instant::now(),
                    node_bound,
                },
            );
        }
    }
    fn disco_packet(&mut self, via: DiscoSource, packet: &[u8]) {
        let Some(sender) = packet.get(6..38) else {
            return;
        };
        let source = match via {
            DiscoSource::Relay(key) => {
                if self.peers.get(&key).is_none_or(|p| p.disco_key != sender) {
                    return;
                }
                None
            }
            DiscoSource::Udp(addr) => {
                if !allowed_endpoint(addr, self.block_local_probes)
                    || !self
                        .peers
                        .values()
                        .any(|p| p.verified && p.disco_key == sender)
                {
                    return;
                }
                Some(addr)
            }
        };
        let Ok((disco_key, data)) = open_disco(&self.key, packet) else {
            return;
        };
        if data.get(1) != Some(&0) {
            return;
        }
        // A discovery key need not be unique. Decrypt once, then look up
        // the ping's node or the owner of the outstanding pong transaction.
        let key = match via {
            DiscoSource::Relay(key) => key,
            DiscoSource::Udp(addr) => match data[0] {
                1 if data.len() >= 46 => data[14..46].try_into().unwrap(),
                2 if data.len() >= 32 => {
                    let txid: &[u8; 12] = data[2..14].try_into().unwrap();
                    let Some(owner) = self.server.or_else(|| {
                        self.peers
                            .values()
                            .find(|peer| {
                                peer.verified
                                    && peer.disco_key == disco_key
                                    && self
                                        .probes
                                        .get(&(peer.key, addr))
                                        .is_some_and(|probe| probe.txid == *txid)
                            })
                            .map(|peer| peer.key)
                    }) else {
                        return;
                    };
                    owner
                }
                _ => return,
            },
        };
        let Some(peer) = self.peers.get(&key) else {
            return;
        };
        if peer.disco_key != disco_key || (!peer.verified && data[0] != 3) {
            return;
        }
        match data[0] {
            1 if data.get(14..46) == Some(key.as_slice()) => {
                let mut pong = vec![2, 0];
                pong.extend_from_slice(&data[2..14]);
                let endpoint =
                    source.unwrap_or_else(|| SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0));
                pong.extend_from_slice(&ip16(endpoint.ip()));
                pong.extend_from_slice(&endpoint.port().to_be_bytes());
                if let Ok(frame) = seal_disco(&self.key, &peer.disco_key, &pong) {
                    if let Some(src) = source {
                        self.network.send(&frame, src);
                    } else {
                        self.send_relay(key, frame);
                    }
                }
                // Responding to a ping is not enough to trust its source. Probe it
                // ourselves to establish bidirectional reachability.
                if let Some(src) = source {
                    let mut shared = false;
                    for other in self
                        .peers
                        .values()
                        .filter(|p| p.key != key && p.verified && p.disco_key == disco_key)
                    {
                        shared = true;
                        self.probes.remove(&(other.key, src));
                        if self.paths.direct(PeerKey(other.key)) == Some(src) {
                            self.paths.set(PeerKey(other.key), None);
                        }
                    }
                    let (fresh, evicted) = self.peers.get_mut(&key).unwrap().candidates.learn(src);
                    if let Some(addr) = evicted {
                        self.probes.remove(&(key, addr));
                    }
                    if fresh
                        || self.probes.contains_key(&(key, src))
                        || shared && self.paths.direct(PeerKey(key)) != Some(src)
                    {
                        self.probe(key, src, true);
                    }
                }
            }
            2 if data.len() >= 32 => {
                let txid: [u8; 12] = data[2..14].try_into().unwrap();
                if let Some(endpoint) = source
                    && let Some(probe) = self.probes.get(&(key, endpoint))
                    && probe.txid == txid
                    && probe.sent.elapsed() < PROBE_TTL
                {
                    let node_bound = probe.node_bound;
                    self.probes.remove(&(key, endpoint));
                    // A shared discovery key authenticates a pong but does not
                    // identify the node. Require a matching ping in this exchange.
                    if !node_bound
                        && self
                            .peers
                            .values()
                            .any(|p| p.verified && p.key != key && p.disco_key == disco_key)
                    {
                        return;
                    }
                    let peer = self.peers.get_mut(&key).unwrap();
                    peer.last_seen = tokio::time::Instant::now();
                    peer.candidates.learn(endpoint);
                    self.paths.set(PeerKey(key), Some(endpoint));
                }
                if self.server == Some(key)
                    && let Some(index) = self.pings.iter().position(|p| p.txid == Some(txid))
                {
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
                let mut candidates = Candidates::default();
                for addr in announced.take(MAX_CANDIDATES) {
                    if allowed_endpoint(addr, self.block_local_probes) {
                        candidates.learn(addr);
                    }
                }
                if !peer.verified {
                    self.peers.get_mut(&key).unwrap().candidates = candidates;
                    return;
                }
                // Only reconcile this peer's candidates. An unchanged address
                // keeps its original transaction and deadline.
                for addr in peer.candidates.retained_addresses() {
                    if !candidates.retained_addresses().any(|a| a == addr) {
                        self.probes.remove(&(key, addr));
                    }
                }
                for endpoint in candidates.addresses() {
                    self.probe(key, endpoint, false);
                }
                let peer = self.peers.get_mut(&key).unwrap();
                peer.last_seen = tokio::time::Instant::now();
                peer.candidates = candidates;
            }
            _ => {}
        }
    }
    async fn udp_packet(&mut self, data: &[u8], source: SocketAddr) {
        if self.network.mode == UdpMode::Disabled {
            return;
        }
        if self.network.binding(data, source) {
            self.last_advertise = Instant::now() - Duration::from_secs(60);
            return;
        }
        if data.starts_with(DISCO_MAGIC) {
            self.disco_packet(DiscoSource::Udp(source), data);
        } else {
            let keys = self
                .peers
                .iter()
                .filter(|(_, p)| {
                    p.verified
                        && (self.paths.direct(PeerKey(p.key)) == Some(source)
                            || p.candidates.addresses().any(|addr| addr == source))
                })
                .map(|(k, _)| *k)
                .collect::<Vec<_>>();
            // DERP-authenticated registration bounds this trial set. BoringTun
            // verifies the WireGuard MAC and peer identity before yielding IP.
            for key in keys {
                self.incoming(key, data, Some(source)).await;
            }
        }
    }
}

fn fresh_tunnel(key: &Identity, remote: [u8; 32], psk: Option<&PresharedKey>, index: u32) -> Tunn {
    Tunn::new(
        key.0.into(),
        remote.into(),
        psk.map(|key| key.0),
        Some(25),
        index,
        None,
    )
}

fn new_socket(size: TcpBufferSize) -> tcp::Socket<'static> {
    let buffer = || tcp::SocketBuffer::new(vec![0; size as usize]);
    let mut socket = tcp::Socket::new(buffer(), buffer());
    socket.set_congestion_control(tcp::CongestionControl::Cubic);
    socket.set_nagle_enabled(false);
    socket.set_ack_delay(None);
    socket.set_timeout(Some(TCP_TIMEOUT));
    socket
}
fn ip16(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
        IpAddr::V6(ip) => ip.octets(),
    }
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
    use crate::stream::limits::BUFFER_SIZE;
    use crate::{Address, Admission, Client, ClientConfig, Server};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    mod hardening;

    #[test]
    fn tcp_socket_reserves_the_selected_capacity_in_both_directions() {
        for (size, bytes) in [
            (TcpBufferSize::KiB128, 128 * 1024),
            (TcpBufferSize::KiB256, 256 * 1024),
            (TcpBufferSize::default(), 1024 * 1024),
        ] {
            let socket = new_socket(size);
            assert_eq!(socket.send_capacity(), bytes);
            assert_eq!(socket.recv_capacity(), bytes);
        }
    }

    #[tokio::test]
    async fn dial_and_accept_keep_their_own_tcp_capacities() {
        use TcpBufferSize::{KiB128, KiB256};
        for (outbound, inbound) in [(KiB256, KiB128), (KiB128, KiB256)] {
            let (mut client, mut server, mut listener, mut dial) =
                pending_tcp_with_sizes(outbound, inbound).await;
            forward(&mut client, &mut server, 3);
            forward(&mut server, &mut client, 4);
            let _dialed = dial.try_recv().unwrap().unwrap();
            let _accepted = listener.try_accept().unwrap();
            for (endpoint, size) in [(&client, outbound), (&server, inbound)] {
                let socket = endpoint
                    .sockets
                    .get::<tcp::Socket>(endpoint.links[0].socket);
                assert_eq!(socket.send_capacity(), size as usize);
                assert_eq!(socket.recv_capacity(), size as usize);
            }
        }
    }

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
    type PendingTcp = (
        Actor,
        Actor,
        Listener,
        oneshot::Receiver<crate::Result<Stream>>,
    );

    async fn pending_tcp() -> PendingTcp {
        pending_tcp_with_sizes(TcpBufferSize::default(), TcpBufferSize::default()).await
    }

    async fn pending_tcp_with_sizes(outbound: TcpBufferSize, inbound: TcpBufferSize) -> PendingTcp {
        let (region, _relay) = derp::start_local_relay().await.unwrap();
        let (mut client, _c) = Actor::new(
            Identity::generate(),
            region.clone(),
            None,
            None,
            Route::new(UdpMode::Disabled, None, false),
            outbound,
        )
        .await
        .unwrap();
        let (mut server, _s) = Actor::new(
            Identity::generate(),
            region,
            Some(ServerConfig::default()),
            None,
            Route::new(UdpMode::Disabled, None, false),
            inbound,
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
    async fn full_windows_reopen_after_crossed_retransmissions() {
        // Lose traffic in both directions just after both windows reopen.
        // Then exercise a staggered reply against an already-full window.
        transfer_with_paused_readers(0, 10..450).await;
        transfer_with_paused_readers(512, 0..0).await;
    }

    async fn transfer_with_paused_readers(reply_start: i64, loss: std::ops::Range<i64>) {
        use futures_util::FutureExt;
        let size = TcpBufferSize::KiB256;
        let (mut client, mut server, mut listener, mut dial) =
            pending_tcp_with_sizes(size, size).await;
        // Lose the SYN-ACK. The replacement port has an unrelated initial
        // sequence number; both loss cases must work on this fresh tuple.
        client.device.incoming.clear();
        client.links[0].started -= Duration::from_secs(4);
        client.retry_stalled_syns(SmolInstant::from_millis(3));
        while let Some(reset) = client.device.outgoing.pop_front() {
            server.receive_ip(client.key.public_key(), &reset);
        }
        server.poll_tcp(SmolInstant::from_millis(4));
        forward(&mut client, &mut server, 5);
        forward(&mut server, &mut client, 6);
        forward(&mut client, &mut server, 7);
        forward(&mut server, &mut client, 8);
        let mut streams = [
            dial.try_recv().unwrap().unwrap(),
            listener.try_accept().unwrap(),
        ];
        let total = 2 * size as usize;
        let block = [vec![0x5a; BUFFER_SIZE], vec![0xa5; BUFFER_SIZE]];
        let mut sent = [0; 2];
        let mut received = [0; 2];
        let mut eof = [false; 2];
        let mut buf = vec![0; BUFFER_SIZE];

        // Deliver one frame at a time as the relay does. Let both receive
        // windows close and both retransmit timers fire before either read.
        let resume = reply_start + 2500;
        for tick in 0..resume + 3000 {
            for (i, stream) in streams.iter_mut().enumerate() {
                if (i == 0 || tick >= reply_start)
                    && sent[i] < total
                    && let Some(n) = stream
                        .write(&block[i][..(total - sent[i]).min(BUFFER_SIZE)])
                        .now_or_never()
                {
                    sent[i] += n.unwrap();
                }
                if tick == resume {
                    assert_eq!(sent[i], total);
                    stream.shutdown().await.unwrap();
                }
                if tick >= resume
                    && !eof[i]
                    && let Some(n) = stream.read(&mut buf).now_or_never()
                {
                    let n = n.unwrap();
                    eof[i] = n == 0;
                    assert!(buf[..n] == block[1 - i][..n]);
                    received[i] += n;
                }
            }
            if eof == [true, true] {
                break;
            }
            let now = SmolInstant::from_millis(9 + tick);
            client.poll_tcp(now);
            server.poll_tcp(now);
            let deliver = !loss.contains(&(tick - resume));
            if let Some(packet) = client.device.outgoing.pop_front()
                && deliver
            {
                server.receive_ip(client.key.public_key(), &packet);
            }
            if let Some(packet) = server.device.outgoing.pop_front()
                && deliver
            {
                client.receive_ip(server.key.public_key(), &packet);
            }
        }
        assert_eq!(received, [total; 2]);
        assert_eq!(eof, [true; 2]);
    }

    #[tokio::test]
    async fn a_warm_stream_cannot_overrun_the_relay_queue() {
        use futures_util::FutureExt;
        const RELAY_QUEUE: usize = 32;
        let (mut client, mut server, mut listener, mut dial) = pending_tcp().await;
        forward(&mut client, &mut server, 3);
        forward(&mut server, &mut client, 4);
        let mut app = dial.try_recv().unwrap().unwrap();
        let mut remote = listener.try_accept().unwrap();

        // Grow the congestion window past one pipe's worth of data before
        // withholding ACKs. Each segment fills a 1280-byte IPv6/TCP packet.
        let mut segment = [0; 1280 - 40 - 20];
        let mut ms = 5;
        for _ in 0..BUFFER_SIZE.div_ceil(segment.len()) {
            app.write_all(&segment).await.unwrap();
            forward(&mut client, &mut server, ms);
            forward(&mut server, &mut client, ms + 1);
            remote
                .read_exact(&mut segment)
                .now_or_never()
                .expect("warm-up segment stalled")
                .unwrap();
            ms += 2;
        }

        // The same write fits in a single turn on a selected direct path.
        let data: Vec<u8> = (0..BUFFER_SIZE).map(|i| (i % 251) as u8).collect();
        client.network.mode = UdpMode::Auto;
        let peer = server.key.public_key();
        client.paths.set(peer, Some(([127, 0, 0, 1], 1234).into()));
        app.write_all(&data).await.unwrap();
        forward(&mut client, &mut server, ms);
        forward(&mut server, &mut client, ms + 1);
        let mut received = vec![0; BUFFER_SIZE];
        remote
            .read_exact(&mut received)
            .now_or_never()
            .expect("direct path paced")
            .unwrap();
        assert!(received == data);
        client.paths.set(peer, None);
        ms += 2;

        app.write_all(&data).await.unwrap();
        app.shutdown().await.unwrap();
        // Hold back every ACK, so only the client's own deadlines can send the rest.
        let mut previous = 0;
        while !server.links[0].received_fin {
            let sent = client.links[0].sent_end;
            // Extra wakes in the same millisecond must not enlarge the burst.
            for _ in 0..=RELAY_QUEUE {
                forward(&mut client, &mut server, ms);
            }
            let burst = server.device.incoming.len();
            assert!(
                previous + burst <= RELAY_QUEUE,
                "{previous} then {burst} packets"
            );
            previous = burst;
            assert!(client.links[0].sent_end > sent, "woke without new data");
            server.poll_tcp(SmolInstant::from_millis(ms));
            let next = client.next_deadline().expect("no deadline") - client.start;
            assert!(next.as_millis() as i64 > ms, "deadline would spin");
            ms = next.as_millis() as i64;
        }
        received.clear();
        remote
            .read_to_end(&mut received)
            .now_or_never()
            .expect("missing EOF")
            .unwrap();
        assert!(received == data, "corrupted bulk write");
    }

    #[tokio::test]
    async fn a_zero_window_cannot_move_a_reply_past_sent_data() {
        let (mut client, mut server, mut listener, mut dial) = pending_tcp().await;
        forward(&mut client, &mut server, 3);
        forward(&mut server, &mut client, 4);
        let mut app = dial.try_recv().unwrap().unwrap();
        let _peer = listener.try_accept().unwrap();
        app.write_u8(42).await.unwrap();
        forward(&mut client, &mut server, 5);
        server.poll_tcp(SmolInstant::from_millis(6));
        let mut ack = server.device.outgoing.pop_front().unwrap();
        let mut tcp = TcpPacket::new_checked(&mut ack[40..]).unwrap();
        let sent = tcp.ack_number();
        tcp.set_window_len(0);
        tcp.set_ack_number(sent + 1);
        tcp.fill_checksum(&server.local.into(), &client.local.into());
        client.receive_ip(server.key.public_key(), &ack);
        client.poll_tcp(SmolInstant::from_millis(7));
        let challenge = client.device.outgoing.pop_front().unwrap();
        let reply = TcpPacket::new_checked(&challenge[40..]).unwrap();
        assert_eq!(reply.seq_number(), sent);
        assert!(reply.ack() && !reply.rst());
    }

    #[tokio::test]
    async fn idle_tcp_remains_usable_past_the_silent_peer_timeout() {
        let (mut client, mut server, mut listener, mut dial) = pending_tcp().await;
        forward(&mut client, &mut server, 3);
        forward(&mut server, &mut client, 4);
        let mut app = dial.try_recv().unwrap().unwrap();
        let mut remote = listener.try_accept().unwrap();
        // Like the Go benchmark peer, answer probes but do not initiate them
        // or impose a separate local TCP idle timeout.
        server.next_idle_probe = SmolInstant::from_secs(120);
        server
            .sockets
            .get_mut::<tcp::Socket>(server.links[0].socket)
            .set_timeout(None);
        for ms in (250..=70000).step_by(250) {
            forward(&mut client, &mut server, ms);
            forward(&mut server, &mut client, ms + 1);
        }
        app.write_u8(42).await.unwrap();
        forward(&mut client, &mut server, 70002);
        forward(&mut server, &mut client, 70003);
        assert_eq!(remote.read_u8().await.unwrap(), 42);
    }

    #[tokio::test]
    async fn a_lost_fin_is_retransmitted() {
        recover_lost_fin(0, false, None).await;
    }

    #[tokio::test]
    async fn a_port_retry_cannot_strand_another_streams_fin() {
        use futures_util::FutureExt;
        let (mut client, mut server, mut listener, mut dial) = pending_tcp().await;
        forward(&mut client, &mut server, 3);
        forward(&mut server, &mut client, 4);
        let mut app = dial.try_recv().unwrap().unwrap();
        let mut remote = listener.try_accept().unwrap();

        let (result, retry) = oneshot::channel();
        client.command(Command::Dial { port: 1234, result }).await;
        client.poll_tcp(SmolInstant::from_millis(5));
        client.device.outgoing.clear(); // Lose the second dial's SYN.
        client.links[1].started -= Duration::from_secs(4);
        app.write_u8(42).await.unwrap();
        forward(&mut client, &mut server, 6);
        forward(&mut server, &mut client, 7);
        let ack = client.device.incoming.front().unwrap().clone();
        let now = SmolInstant::from_millis(8);
        client.poll_tcp(now);

        // Lose the first stream's deferred FIN sent alongside the dial reset.
        client.relay_budget = 0;
        app.shutdown().await.unwrap();
        client.poll_tcp(now);
        client.retry_stalled_syns(now);
        assert!(
            client
                .device
                .outgoing
                .iter()
                .any(|p| TcpPacket::new_unchecked(&p[40..]).fin())
        );
        client.device.outgoing.clear();
        drop(retry);

        for ms in 9..12 {
            client.receive_ip(server.key.public_key(), &ack);
            client.poll_tcp(SmolInstant::from_millis(ms));
        }
        for ms in (250..=5_000).step_by(250) {
            forward(&mut client, &mut server, ms);
            forward(&mut server, &mut client, ms + 1);
        }
        let mut received = Vec::new();
        remote
            .read_to_end(&mut received)
            .now_or_never()
            .expect("missing EOF")
            .unwrap();
        assert_eq!(received, [42]);
    }

    #[tokio::test]
    async fn duplicate_acks_cannot_strand_a_lost_fin_before_a_reply() {
        recover_lost_fin(3, false, None).await;
    }

    #[tokio::test]
    async fn duplicate_acks_cannot_strand_a_lost_fin_when_both_writers_close() {
        recover_lost_fin(3, true, None).await;
    }

    #[tokio::test]
    async fn duplicate_acks_after_a_window_update_cannot_strand_a_lost_fin() {
        // The first ACK changes the advertised window. The next three repeat it.
        recover_lost_fin(4, false, Some(1024)).await;
    }

    async fn recover_lost_fin(ack_count: i64, crossed: bool, window: Option<u16>) {
        use futures_util::FutureExt;
        let (mut client, mut server, mut listener, mut dial) = pending_tcp().await;
        forward(&mut client, &mut server, 3);
        forward(&mut server, &mut client, 4);
        let mut app = dial.try_recv().unwrap().unwrap();
        let mut remote = listener.try_accept().unwrap();

        // Acknowledge the request, then lose only the standalone FIN.
        app.write_u8(7).await.unwrap();
        client.poll_tcp(SmolInstant::from_millis(5));
        let request = client.device.outgoing.pop_front().unwrap();
        server.receive_ip(client.key.public_key(), &request);
        forward(&mut server, &mut client, 6);
        client.poll_tcp(SmolInstant::from_millis(7));
        app.shutdown().await.unwrap();
        client.poll_tcp(SmolInstant::from_millis(8));
        let lost = client.device.outgoing.pop_front().unwrap();
        let fin = TcpPacket::new_checked(&lost[40..]).unwrap();
        assert!(fin.fin() && fin.payload().is_empty());

        if crossed {
            remote.write_u8(42).await.unwrap();
            remote.shutdown().await.unwrap();
            forward(&mut server, &mut client, 9);
            client.poll_tcp(SmolInstant::from_millis(10));
        }
        // Repeated data elicits duplicate ACKs, even after a crossed FIN.
        for i in 0..ack_count {
            server.receive_ip(client.key.public_key(), &request);
            server.poll_tcp(SmolInstant::from_millis(11 + i * 2));
            let mut ack = server.device.outgoing.pop_front().unwrap();
            if let Some(window) = window {
                let mut tcp = TcpPacket::new_checked(&mut ack[40..]).unwrap();
                tcp.set_window_len(window);
                tcp.fill_checksum(&server.local.into(), &client.local.into());
            }
            client.receive_ip(server.key.public_key(), &ack);
            client.poll_tcp(SmolInstant::from_millis(12 + i * 2));
        }
        let (tx, rx) = oneshot::channel();
        client.command(Command::Drain(tx)).await;
        let _drain = rx.await.unwrap();
        assert!(!client.drain_ready());
        for ms in (250..=5_000).step_by(250) {
            forward(&mut client, &mut server, ms);
            forward(&mut server, &mut client, ms + 1);
        }
        let mut received = Vec::new();
        remote
            .read_to_end(&mut received)
            .now_or_never()
            .expect("missing request EOF")
            .unwrap();
        assert_eq!(received, [7]);
        assert!(client.drain_ready());

        if !crossed {
            remote.write_u8(42).await.unwrap();
            remote.shutdown().await.unwrap();
        }
        for ms in (6_000..=10_000).step_by(250) {
            forward(&mut server, &mut client, ms);
            forward(&mut client, &mut server, ms + 1);
        }
        received.clear();
        app.read_to_end(&mut received)
            .now_or_never()
            .expect("missing reply EOF")
            .unwrap();
        assert_eq!(received, [42]);
    }

    #[tokio::test]
    async fn half_closed_stream_can_receive_a_delayed_response() {
        let (mut client, mut server, mut listener, mut dial) = pending_tcp().await;
        forward(&mut client, &mut server, 3);
        let mut app = dial.try_recv().unwrap().unwrap();
        app.shutdown().await.unwrap();
        forward(&mut client, &mut server, 4);
        forward(&mut server, &mut client, 5);
        let mut remote = listener.try_accept().unwrap();
        assert_eq!(remote.read(&mut [0]).await.unwrap(), 0);
        for ms in (250..=70_000).step_by(250) {
            forward(&mut client, &mut server, ms);
            forward(&mut server, &mut client, ms + 1);
        }
        remote.write_u8(42).await.unwrap();
        remote.shutdown().await.unwrap();
        forward(&mut server, &mut client, 70_002);
        forward(&mut client, &mut server, 70_003);
        assert_eq!(app.read_u8().await.unwrap(), 42);
        assert_eq!(app.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn dropping_the_reader_bounds_teardown_even_if_the_peer_keeps_writing() {
        let (mut client, mut server, mut listener, mut dial) = pending_tcp().await;
        forward(&mut client, &mut server, 3);
        let mut app = dial.try_recv().unwrap().unwrap();
        app.write_u8(7).await.unwrap();
        drop(app);
        forward(&mut client, &mut server, 4);
        forward(&mut server, &mut client, 5);
        let mut remote = listener.try_accept().unwrap();
        assert_eq!(remote.read_u8().await.unwrap(), 7);
        for ms in (10..=70_000).step_by(1000) {
            if client.links.is_empty() {
                break;
            }
            remote.write_u8(1).await.unwrap();
            forward(&mut server, &mut client, ms);
            forward(&mut client, &mut server, ms + 1);
        }
        assert_eq!(client.status().available_tcp_slots, MAX_CONNECTIONS);
    }

    #[tokio::test]
    async fn dropping_a_writer_does_not_truncate_a_slow_but_progressing_send() {
        let (mut client, mut server, mut listener, mut dial) = pending_tcp().await;
        forward(&mut client, &mut server, 3);
        let mut app = dial.try_recv().unwrap().unwrap();
        let data = vec![47; BUFFER_SIZE];
        app.write_all(&data).await.unwrap();
        app.shutdown().await.unwrap();
        drop(app);
        forward(&mut client, &mut server, 4);
        // Delay consecutive windows past a minute in total, never a minute
        // without progress. The peer must get the entire write and FIN.
        for ms in [31_000, 62_000] {
            forward(&mut server, &mut client, ms);
            forward(&mut client, &mut server, ms + 1);
        }
        for ms in 62_002..62_050 {
            forward(&mut server, &mut client, ms);
            forward(&mut client, &mut server, ms);
        }
        let mut remote = listener.try_accept().unwrap();
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), remote.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert!(received == data, "lost data after dropping a slow writer");
    }

    #[tokio::test]
    async fn short_connections_reuse_slots_and_reack_a_lost_final_ack() {
        let (mut client, mut server, mut listener, mut dial) = pending_tcp().await;
        let mut ms = 3;
        for i in 0..40 {
            if i != 0 {
                let (result, rx) = oneshot::channel();
                client.command(Command::Dial { port: 1234, result }).await;
                dial = rx;
                forward(&mut client, &mut server, ms);
                forward(&mut server, &mut client, ms + 1);
                ms += 2;
            }
            forward(&mut client, &mut server, ms);
            let mut app = dial.try_recv().unwrap().unwrap();
            app.shutdown().await.unwrap();
            forward(&mut client, &mut server, ms + 1);
            forward(&mut server, &mut client, ms + 2);
            let mut remote = listener.try_accept().unwrap();
            let repeated_data = if i == 1 {
                remote.write_u8(9).await.unwrap();
                forward(&mut server, &mut client, ms + 2);
                client.device.incoming.back().cloned()
            } else {
                None
            };
            remote.shutdown().await.unwrap();
            drop(remote);
            forward(&mut server, &mut client, ms + 3);
            // Even with no credit, cache the final ACK before freeing the slot.
            client.relay_budget = 0;
            client.relay_refill = SmolInstant::from_millis(ms + 5);
            client.poll_tcp(SmolInstant::from_millis(ms + 4));
            if i == 1 {
                assert_eq!(app.read_u8().await.unwrap(), 9);
                let final_ack = client.device.outgoing.pop_back().unwrap();
                client.device.outgoing.clear();
                client.receive_ip(server.key.public_key(), &repeated_data.unwrap());
                assert_eq!(client.device.outgoing.back(), Some(&final_ack));
            }
            assert_eq!(app.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(client.status().available_tcp_slots, MAX_CONNECTIONS - 1);
            drop(app);
            if i == 0 {
                client.device.outgoing.clear();
                ms += 1500;
                forward(&mut server, &mut client, ms + 4);
                client.poll_tcp(SmolInstant::from_millis(ms + 5));
                let ack =
                    TcpPacket::new_checked(&client.device.outgoing.front().unwrap()[40..]).unwrap();
                assert!(ack.ack() && !ack.rst());
            }
            forward(&mut client, &mut server, ms + 5);
            forward(&mut server, &mut client, ms + 6);
            assert!(server.links.is_empty(), "last ACK did not close the peer");
            assert_eq!(client.status().available_tcp_slots, MAX_CONNECTIONS);
            ms += 7;
        }
        assert_eq!(client.status().active_tcp_connections, 0);
    }

    #[tokio::test]
    async fn reset_after_local_fin_is_not_end_of_response() {
        let (mut client, mut server, mut listener, mut dial) = pending_tcp().await;
        forward(&mut client, &mut server, 3);
        forward(&mut server, &mut client, 4);
        let mut app = dial.try_recv().unwrap().unwrap();
        let _request = listener.try_accept().unwrap();
        let retired = server.links.pop().unwrap();
        server.sockets.remove(retired.socket);
        app.shutdown().await.unwrap();
        forward(&mut client, &mut server, 5);
        forward(&mut server, &mut client, 6);
        client.poll_tcp(SmolInstant::from_millis(7));
        assert_eq!(
            app.read_u8().await.unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );
    }

    async fn encrypted_ack(client: &mut Actor, server: &mut Actor, ack: &[u8]) -> Vec<u8> {
        let server_key = server.key.public();
        let client_key = client.key.public();
        client
            .add_peer(server_key, server.key.discovery_key())
            .await;
        server
            .add_peer(client_key, client.key.discovery_key())
            .await;
        let from = &mut server.peers.get_mut(&client_key).unwrap().tunnel;
        let to = &mut client.peers.get_mut(&server_key).unwrap().tunnel;
        let (mut a, mut b) = ([0; 2048], [0; 2048]);
        let TunnResult::WriteToNetwork(init) = from.format_handshake_initiation(&mut a, false)
        else {
            panic!()
        };
        let TunnResult::WriteToNetwork(response) = to.decapsulate(None, init, &mut b) else {
            panic!()
        };
        let TunnResult::WriteToNetwork(proof) = from.decapsulate(None, response, &mut a) else {
            panic!()
        };
        let _ = to.decapsulate(None, proof, &mut b);
        let TunnResult::WriteToNetwork(frame) = from.encapsulate(ack, &mut a) else {
            panic!()
        };
        frame.to_vec()
    }

    #[tokio::test]
    async fn only_the_matching_keepalive_ack_restores_an_idle_flow() {
        for valid in [false, true] {
            let (mut client, mut server, mut listener, mut dial) = pending_tcp().await;
            forward(&mut client, &mut server, 3);
            forward(&mut server, &mut client, 4);
            let mut app = dial.try_recv().unwrap().unwrap();
            let _peer = listener.try_accept().unwrap();
            client.rebind().await.unwrap();
            forward(&mut client, &mut server, 5);
            server.poll_tcp(SmolInstant::from_millis(6));
            let mut ack = server.device.outgoing.pop_front().unwrap();
            if !valid {
                let mut tcp = TcpPacket::new_checked(&mut ack[40..]).unwrap();
                tcp.set_ack_number(tcp.ack_number() + 1000);
                tcp.fill_checksum(&server.local.into(), &client.local.into());
            }
            let encrypted = encrypted_ack(&mut client, &mut server, &ack).await;
            client.incoming(server.key.public(), &encrypted, None).await;
            client.poll_tcp(SmolInstant::from_millis(7));
            if let Some(deadline) = &mut client.links[0].recover_by {
                *deadline = Instant::now();
            }
            client.poll_tcp(SmolInstant::from_millis(8));
            if valid {
                app.write_u8(9).await.unwrap();
            } else {
                let error = tokio::time::timeout(Duration::from_secs(1), app.read_u8())
                    .await
                    .unwrap()
                    .unwrap_err();
                assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
            }
        }
    }

    #[tokio::test]
    async fn port_retry_releases_the_old_syn_before_using_the_last_listener_slot() {
        let (mut client, mut server, mut listener, mut dial) = pending_tcp().await;
        let delayed = client.device.incoming.pop_front().unwrap();
        let queue = server.listeners[&1234].tx.clone();
        let _held = queue.try_reserve_many(ACCEPT_BACKLOG - 1).unwrap();
        assert_eq!(queue.capacity(), 0);
        client.links[0].started -= Duration::from_secs(4);
        client.retry_stalled_syns(SmolInstant::from_millis(3));
        // Flush this turn's reset before the replacement SYN is eligible.
        while let Some(packet) = client.device.outgoing.pop_front() {
            server.receive_ip(client.key.public_key(), &packet);
        }
        server.poll_tcp(SmolInstant::from_millis(4));
        assert_eq!(queue.capacity(), 1);
        client.receive_ip(server.key.public_key(), &delayed);
        for ms in (5..13).step_by(2) {
            forward(&mut client, &mut server, ms);
            forward(&mut server, &mut client, ms + 1);
        }
        let mut app = dial.try_recv().unwrap().unwrap();
        let mut accepted = listener.try_accept().unwrap();
        app.write_u8(33).await.unwrap();
        forward(&mut client, &mut server, 13);
        forward(&mut server, &mut client, 14);
        assert_eq!(accepted.read_u8().await.unwrap(), 33);
        assert!(listener.try_accept().is_none());
    }

    #[tokio::test]
    async fn restarted_dial_skips_two_occupied_adjacent_ports() {
        let (mut client, mut server, mut listener, mut first) = pending_tcp().await;
        forward(&mut client, &mut server, 3);
        forward(&mut server, &mut client, 4);
        drop(first.try_recv().unwrap().unwrap());
        let _still_open = listener.try_accept().unwrap();
        let old = client.links.pop().unwrap();
        client.sockets.remove(old.socket);
        let (result, mut adjacent) = oneshot::channel();
        client.command(Command::Dial { port: 1234, result }).await;
        for ms in (5..11).step_by(2) {
            forward(&mut client, &mut server, ms);
            forward(&mut server, &mut client, ms + 1);
        }
        let _adjacent = adjacent.try_recv().unwrap().unwrap();
        let _other_open = listener.try_accept().unwrap();
        let neighbor = client.links.pop().unwrap();
        client.sockets.remove(neighbor.socket);
        assert_eq!(
            neighbor.flow.0.port,
            old.flow.0.port.wrapping_add(1) | 0x8000
        );
        client.next_port = old.flow.0.port;
        let (result, mut second) = oneshot::channel();
        client.command(Command::Dial { port: 1234, result }).await;
        assert_eq!(old.flow, client.links[0].flow);
        forward(&mut client, &mut server, 11);
        server.poll_tcp(SmolInstant::from_millis(12));
        assert!(listener.try_accept().is_none());
        client.links[0].started -= Duration::from_secs(4);
        client.retry_stalled_syns(SmolInstant::from_millis(13));
        let new_flow = client.links[0].flow;
        assert_ne!(old.flow, new_flow);
        assert_ne!(neighbor.flow, new_flow);
        client.retry_stalled_syns(SmolInstant::from_millis(14));
        assert_eq!(client.links[0].flow, new_flow);
        for ms in (15..23).step_by(2) {
            forward(&mut client, &mut server, ms);
            forward(&mut server, &mut client, ms + 1);
        }
        let mut app = second.try_recv().unwrap().unwrap();
        let mut accepted = listener.try_accept().unwrap();
        app.write_u8(8).await.unwrap();
        forward(&mut client, &mut server, 23);
        forward(&mut server, &mut client, 24);
        assert_eq!(accepted.read_u8().await.unwrap(), 8);
        assert!(listener.try_accept().is_none());
    }

    #[tokio::test]
    async fn a_delayed_pre_wake_wireguard_ack_cannot_cancel_the_deadline() {
        let (mut client, mut server, mut listener, mut dial) = pending_tcp().await;
        forward(&mut client, &mut server, 3);
        forward(&mut server, &mut client, 4);
        let mut app = dial.try_recv().unwrap().unwrap();
        let _peer = listener.try_accept().unwrap();
        app.write_u8(42).await.unwrap();
        forward(&mut client, &mut server, 5);
        server.poll_tcp(SmolInstant::from_millis(6));
        let ack = server.device.outgoing.pop_front().unwrap();
        let delayed = encrypted_ack(&mut client, &mut server, &ack).await;
        client.recovery_timeout = Duration::ZERO;
        client.rebind().await.unwrap();
        client.incoming(server.key.public(), &delayed, None).await;
        client.poll_tcp(SmolInstant::from_millis(7));
        let result = tokio::time::timeout(Duration::from_secs(1), app.read_u8())
            .await
            .unwrap();
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn revoke_between_syn_and_ack_invalidates_the_reservation() {
        let (mut client, mut server, mut listener, _dial) = pending_tcp().await;
        let peer = client.key.public_key();
        let (done, rx) = oneshot::channel();
        server
            .command(Command::Access {
                peer,
                allow: false,
                done,
            })
            .await;
        rx.await.unwrap();
        forward(&mut client, &mut server, 3);
        forward(&mut server, &mut client, 4);
        assert!(listener.try_accept().is_none());
        assert_eq!(server.slots.available_permits(), MAX_CONNECTIONS);
        assert_eq!(server.listeners[&1234].tx.capacity(), ACCEPT_BACKLOG);
    }

    #[tokio::test]
    async fn half_open_last_slot_is_reclaimed_before_a_racing_replacement_dial() {
        use futures_util::FutureExt;
        let (mut client, mut server, mut listener, mut dial) = pending_tcp().await;
        server.max_streams_per_peer = MAX_CONNECTIONS;
        let mut held = Vec::new();
        for i in 1..32 {
            let now = 4 * i;
            forward(&mut client, &mut server, now);
            forward(&mut server, &mut client, now + 1);
            held.push((
                dial.try_recv().unwrap().unwrap(),
                listener.try_accept().unwrap(),
            ));
            let (result, rx) = oneshot::channel();
            client.command(Command::Dial { port: 1234, result }).await;
            dial = rx;
            forward(&mut client, &mut server, now + 2);
            forward(&mut server, &mut client, now + 3);
        }
        // The last SYN-ACK is in flight: neither endpoint has committed it.
        let syn_ack = client.device.incoming.pop_front().unwrap();
        client.start = Instant::now() - Duration::from_millis(128);
        server.start = client.start;
        assert_eq!(client.slots.available_permits(), 0);
        assert_eq!(server.slots.available_permits(), 0);
        assert!(listener.try_accept().is_none());
        let (result, rx) = oneshot::channel();
        client.command(Command::Dial { port: 1234, result }).await;
        assert!(matches!(rx.await.unwrap(), Err(Error::Capacity)));
        server.receive_ip(
            client.key.public_key(),
            &syn_packet(client.local, server.local, 5),
        );
        server.poll_tcp(SmolInstant::from_millis(128));
        let refusal = server.device.outgoing.pop_front().unwrap();
        assert!(TcpPacket::new_checked(&refusal[40..]).unwrap().rst());
        assert_eq!(server.links.len(), MAX_CONNECTIONS);
        while client.ready.0.notified().now_or_never().is_some() {}
        drop(dial);
        assert!(
            client.ready.0.notified().now_or_never().is_some(),
            "cancelling the SYN did not wake the actor"
        );
        client.device.incoming.push_back(syn_ack);
        // Simulate select choosing a queued command before the cancellation
        // wake. The cancelled slot must be free without a timer tick.
        let (result, mut rx) = oneshot::channel();
        client.command(Command::Dial { port: 1234, result }).await;
        for ms in [129, 131, 133] {
            forward(&mut client, &mut server, ms);
            forward(&mut server, &mut client, ms + 1);
        }
        let _connected = rx.try_recv().unwrap().unwrap();
        let _accepted = listener.try_accept().unwrap();
        assert!(listener.try_accept().is_none());
    }

    #[tokio::test]
    async fn cancellation_releases_a_slot_even_when_tokio_would_yield() {
        use tokio::task::coop::{consume_budget, has_budget_remaining};
        let (mut client, mut server, mut listener, dial) = pending_tcp().await;
        // Lose the SYN-ACK and all other outgoing SYNs. No handshake can
        // complete or time out to free a client slot.
        client.device.incoming.clear();
        let mut pending = Vec::new();
        for _ in 1..MAX_CONNECTIONS {
            let (result, rx) = oneshot::channel();
            client.command(Command::Dial { port: 1234, result }).await;
            pending.push(rx);
        }
        client.poll_tcp(SmolInstant::from_millis(3));
        client.device.outgoing.clear();
        assert_eq!(client.slots.available_permits(), 0);
        drop(dial);
        let (result, mut rx) = oneshot::channel();
        let mut client = tokio::spawn(async move {
            while has_budget_remaining() {
                consume_budget().await;
            }
            client.command(Command::Dial { port: 1234, result }).await;
            client
        })
        .await
        .unwrap();
        for ms in [4, 6, 8] {
            forward(&mut client, &mut server, ms);
            forward(&mut server, &mut client, ms + 1);
        }
        let _connected = rx.try_recv().unwrap().unwrap();
        let _accepted = listener.try_accept().unwrap();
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
        // Cancellation must still send the reset on a saturated relay.
        client.relay_budget = 0;
        client.relay_refill = SmolInstant::from_millis(4);
        forward(&mut client, &mut server, 3);
        forward(&mut server, &mut client, 4);
        assert!(listener.try_accept().is_none());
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
            listener.try_accept().unwrap().peer_key(),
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
        retained_reply(true).await;
        retained_reply(false).await;
    }

    async fn retained_reply(expire: bool) {
        let (mut client, mut server, mut listener, mut dial) = pending_tcp().await;
        forward(&mut client, &mut server, 3);
        let mut app = dial.try_recv().unwrap().unwrap();
        app.shutdown().await.unwrap();
        forward(&mut client, &mut server, 4);
        forward(&mut server, &mut client, 5);
        let mut peer = listener.try_accept().unwrap();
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
        if expire {
            client.poll_tcp(SmolInstant::from_secs(12));
        }
        let mut reply = vec![0; BUFFER_SIZE];
        app.read_exact(&mut reply).await.unwrap();
        client.poll_tcp(SmolInstant::from_millis(if expire { 13_000 } else { 121 }));
        app.read_to_end(&mut reply).await.unwrap();
        assert!(reply == payload, "truncated reply: {} bytes", reply.len());
        assert_eq!(client.held_streams(server.key.public_key()), 1);
        drop(app);
        assert_eq!(client.held_streams(server.key.public_key()), 0);
        assert_eq!(client.status().available_tcp_slots, MAX_CONNECTIONS);
    }

    #[tokio::test]
    async fn invalid_syns_allocate_nothing_and_pending_flows_are_deduplicated() {
        let (region, _relay) = derp::start_local_relay().await.unwrap();
        let (mut actor, _handle) = Actor::new(
            Identity::generate(),
            region,
            Some(ServerConfig::default()),
            None,
            Route::new(UdpMode::Auto, None, false),
            TcpBufferSize::default(),
        )
        .await
        .unwrap();
        let (queue, _listener) = Queue::listen(1234, ACCEPT_BACKLOG);
        actor.listeners.insert(1234, queue);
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
        assert_eq!(actor.listeners[&1234].tx.capacity(), ACCEPT_BACKLOG);
        for _ in 0..10 {
            actor.receive_ip(peer, &valid);
        }
        assert_eq!(actor.links.len(), 1);
        assert_eq!(actor.listeners[&1234].tx.capacity(), ACCEPT_BACKLOG - 1);
        actor.receive_ip(peer, &syn_packet(source, actor.local, 4322));
        assert_eq!(actor.links.len(), 2);
    }

    #[test]
    fn endpoint_learning_is_bounded_and_rejects_invalid_destinations() {
        let mut endpoints = Vec::new();
        use crate::discovery::remember_endpoint;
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

    #[tokio::test(start_paused = true)]
    async fn drain_deadline_includes_command_backpressure_and_writer_completion() {
        let (commands, mut rx) = mpsc::channel(1);
        let handle = Handle {
            commands,
            cancel: CancellationToken::new(),
            paths: Paths::default(),
            task: None,
        };
        let (status, _read) = oneshot::channel();
        handle.commands.try_send(Command::Status(status)).unwrap();
        let budget = Duration::from_millis(5);
        assert_eq!(handle.drain(budget).await, Err(Error::TimedOut));
        assert!(matches!(rx.recv().await, Some(Command::Status(_))));

        let mut pending = std::pin::pin!(handle.drain(budget));
        assert!(futures_util::poll!(&mut pending).is_pending());
        let Some(Command::Drain(tx)) = rx.recv().await else {
            panic!()
        };
        let (writer, wait) = watch::channel(Ok(()));
        tx.send(wait).unwrap();
        assert_eq!(pending.await, Err(Error::TimedOut));
        assert!(writer.is_closed());

        let start = tokio::time::Instant::now();
        let mut ready = std::pin::pin!(handle.drain(budget));
        assert!(futures_util::poll!(&mut ready).is_pending());
        let Some(Command::Drain(tx)) = rx.recv().await else {
            panic!()
        };
        let (writer, wait) = watch::channel(Ok(()));
        tx.send(wait).unwrap();
        writer.send(Ok(())).unwrap();
        ready.await.unwrap();
        assert!(start.elapsed() < budget);
    }

    #[tokio::test]
    async fn cancelled_drains_behind_a_live_stream_release_their_waits() {
        let (mut client, mut server, mut listener, mut dial) = pending_tcp().await;
        forward(&mut client, &mut server, 3);
        forward(&mut server, &mut client, 4);
        let mut app = dial.try_recv().unwrap().unwrap();
        let _remote = listener.try_accept().unwrap();
        let (tx, rx) = oneshot::channel();
        client.command(Command::Drain(tx)).await;
        let held = rx.await.unwrap();
        for _ in 0..1024 {
            let (tx, rx) = oneshot::channel();
            client.command(Command::Drain(tx)).await;
            let wait = rx.await.unwrap();
            assert!(held.same_channel(&wait));
        }
        assert_eq!(client.drain.as_ref().unwrap().receiver_count(), 1);
        assert!(!client.drain_ready());
        assert!(!held.has_changed().unwrap());
        app.shutdown().await.unwrap();
        forward(&mut client, &mut server, 5);
        forward(&mut server, &mut client, 6);
        client.poll_tcp(SmolInstant::from_millis(7));
        assert!(client.drain_ready());
        drop(held);
        assert!(!client.drain_ready());
    }

    // A finished request whose complete reply is still in the server's stack.
    async fn unsent_reply(reply: &[u8]) -> (Actor, Actor, Handle, Stream) {
        let (mut client, mut server, mut listener, mut dial) = pending_tcp().await;
        let (commands, rx) = mpsc::channel(1);
        server.commands = rx;
        let handle = Handle {
            commands,
            cancel: CancellationToken::new(),
            paths: Paths::default(),
            task: None,
        };
        forward(&mut client, &mut server, 3);
        let mut app = dial.try_recv().unwrap().unwrap();
        app.write_all(b"request").await.unwrap();
        app.shutdown().await.unwrap();
        forward(&mut client, &mut server, 4);
        forward(&mut server, &mut client, 5);
        let mut remote = listener.try_accept().unwrap();
        assert_eq!(read_reply(&mut remote), b"request");
        remote.write_all(reply).await.unwrap();
        remote.shutdown().await.unwrap();
        (client, server, handle, app)
    }

    // Bytes count only once EOF confirms that nothing is missing.
    fn read_reply(stream: &mut Stream) -> Vec<u8> {
        use futures_util::FutureExt;
        let mut bytes = Vec::new();
        let read = stream.read_to_end(&mut bytes).now_or_never();
        read.expect("missing EOF").unwrap();
        bytes
    }

    // Drain through the real endpoint loop, starting at a given TCP time, then
    // give it a turn to react to the result. With no registered peer its
    // packets go nowhere, so delivery stays scripted.
    async fn drain_at(
        server: &mut Actor,
        handle: &Handle,
        ms: u64,
        budget: Duration,
    ) -> crate::Result<()> {
        server.start = Instant::now() - Duration::from_millis(ms);
        let result = tokio::select! {
            result = handle.drain(budget) => result,
            _ = server.drive() => panic!("endpoint stopped"),
        };
        assert!(futures_util::poll!(std::pin::pin!(server.drive())).is_pending());
        result
    }

    #[tokio::test]
    async fn drain_after_a_lost_final_ack_succeeds_only_while_the_client_can_repeat_it() {
        for alive in [true, false] {
            let (mut client, mut server, handle, mut app) = unsent_reply(b"reply").await;
            forward(&mut server, &mut client, 6);
            client.poll_tcp(SmolInstant::from_millis(7));
            assert_eq!(read_reply(&mut app), b"reply");
            assert!(!client.device.outgoing.is_empty(), "expected the final ACK");
            client.device.outgoing.clear();
            let short = Duration::from_millis(50);
            let lost = drain_at(&mut server, &handle, 8, short).await;
            assert_eq!(lost, Err(Error::TimedOut));
            server.poll_tcp(SmolInstant::from_millis(10_000));
            let retry = server.device.outgoing.back().expect("missing FIN");
            assert!(TcpPacket::new_checked(&retry[40..]).unwrap().fin());
            let expected = if alive {
                forward(&mut server, &mut client, 10_000);
                forward(&mut client, &mut server, 10_001);
                Ok(())
            } else {
                drop(client);
                server.device.outgoing.clear();
                Err(Error::TimedOut)
            };
            let result = drain_at(&mut server, &handle, 10_002, short).await;
            assert_eq!(result, expected);
        }
    }

    #[tokio::test]
    async fn drain_deadline_does_not_cut_off_a_slow_reply() {
        let reply: Vec<u8> = (0..BUFFER_SIZE).map(|i| (i % 251) as u8).collect();
        let (mut client, mut server, handle, mut app) = unsent_reply(&reply).await;
        // Only the first segment arrives in time. The rest needs the server to
        // keep retransmitting after the deadline.
        server.poll_tcp(SmolInstant::from_millis(6));
        let first = server.device.outgoing.pop_front().unwrap();
        server.device.outgoing.clear();
        client.receive_ip(server.key.public_key(), &first);
        forward(&mut client, &mut server, 7);
        let early = drain_at(&mut server, &handle, 8, Duration::from_millis(50)).await;
        assert_eq!(early, Err(Error::TimedOut));
        for ms in 10_000..10_050 {
            forward(&mut client, &mut server, ms);
            forward(&mut server, &mut client, ms);
        }
        assert!(read_reply(&mut app) == reply, "corrupt or truncated reply");
        let budget = Duration::from_secs(5);
        assert_eq!(drain_at(&mut server, &handle, 10_050, budget).await, Ok(()));
    }

    #[tokio::test]
    async fn full_relay_queue_cannot_stall_meow_or_close() {
        let (region, _relay) = derp::start_local_relay().await.unwrap();
        let (mut actor, mut handle) = Actor::new(
            Identity::generate(),
            region,
            Some(ServerConfig {
                admission: Admission::Any,
                ..Default::default()
            }),
            None,
            Route::new(UdpMode::Auto, None, false),
            TcpBufferSize::default(),
        )
        .await
        .unwrap();
        let peer = Identity::generate();
        actor.add_peer(peer.public(), peer.discovery_key()).await;
        actor.server = Some(peer.public());
        let (outgoing, mut receiver) = mpsc::channel(1);
        // Keep the original relay session alive while its outbound queue is stalled.
        let _session = std::mem::replace(&mut actor.relay.outgoing, outgoing);
        actor.send_relay(peer.public(), vec![]);
        let (result, _received) = oneshot::channel();
        let mut ping = PendingPing {
            started: Instant::now(),
            sent: Instant::now(),
            disco: false,
            txid: None,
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
            actor.incoming(peer.public(), &meow, None),
        )
        .await
        .expect("full relay queue stalled peer registration");
        handle.task = Some(tokio::spawn(async move { actor.run().await }));
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut stalled = std::pin::pin!(handle.drain(Duration::from_millis(100)));
            assert!(futures_util::poll!(&mut stalled).is_pending());
            assert_eq!(handle.status().await.unwrap().active_tcp_connections, 0);
            assert_eq!(stalled.await, Err(Error::TimedOut));
            // No writer is polling the channel during a reconnect. Once
            // there is no preceding work, drain must not depend on it.
            drop(receiver.try_recv().unwrap());
            handle.drain(Duration::from_millis(250)).await.unwrap();
        })
        .await
        .expect("relay backpressure stalled the endpoint actor");
        tokio::time::timeout(Duration::from_secs(1), handle.close())
            .await
            .expect("actor failed to close")
            .unwrap();
    }

    #[tokio::test]
    async fn shutdown_with_a_full_relay_queue_resets_the_peer_unless_the_writer_stays_blocked() {
        for stalled in [false, true] {
            tokio::time::timeout(Duration::from_secs(10), close_under_pressure(stalled))
                .await
                .expect("relay pressure prevented shutdown or the peer missed the reset");
        }
    }

    async fn close_under_pressure(stalled: bool) {
        let (region, _relay) = derp::start_local_relay().await.unwrap();
        let server = Server::start(ServerConfig {
            region: Some(region.clone()),
            admission: Admission::Any,
            udp: UdpMode::Disabled,
            ..Default::default()
        })
        .await
        .unwrap();
        let mut listener = server.listen(1234).await.unwrap();
        let (mut actor, handle) = Actor::new(
            Identity::generate(),
            region,
            None,
            Some(server.address().0),
            Route::new(UdpMode::Disabled, None, false),
            TcpBufferSize::default(),
        )
        .await
        .unwrap();
        let connect = async {
            let (result, pong) = oneshot::channel();
            handle
                .commands
                .send(Command::Ping {
                    disco: false,
                    result,
                })
                .await
                .unwrap();
            pong.await.unwrap().unwrap();
            let (result, dial) = oneshot::channel();
            handle
                .commands
                .send(Command::Dial { port: 1234, result })
                .await
                .unwrap();
            (
                dial.await.unwrap().unwrap(),
                listener.accept().await.unwrap(),
            )
        };
        let (_request, mut peer) = tokio::select! {
            pair = connect => pair,
            _ = actor.drive() => panic!("connection failed"),
        };

        // Hold a real packet ahead of the reset. The relay must not see
        // either packet until the actor is already trying to shut down.
        let (tx, mut held) = mpsc::channel(1);
        let writer = std::mem::replace(&mut actor.relay.outgoing, tx);
        let ping = protocol::encode_meow_ping(&actor.key.public(), &actor.key.discovery_key());
        actor.send_relay(server.public_key().0, ping);
        drop(handle);
        let mut closing = std::pin::pin!(actor.run());
        assert!(futures_util::poll!(&mut closing).is_pending());
        if stalled {
            tokio::time::timeout(Duration::from_secs(1), closing)
                .await
                .expect("a blocked writer stalled close")
                .unwrap();
        } else {
            loop {
                tokio::select! {
                    result = &mut closing => break result.unwrap(),
                    Some(packet) = held.recv() => writer.send(packet).await.unwrap(),
                }
            }
            assert_eq!(
                peer.read_u8().await.unwrap_err().kind(),
                std::io::ErrorKind::ConnectionReset
            );
        }
    }

    #[tokio::test]
    async fn pending_pings_are_bounded_and_cancellation_reclaims_capacity() {
        let (region, _relay) = derp::start_local_relay().await.unwrap();
        let (mut actor, _handle) = Actor::new(
            Identity::generate(),
            region,
            None,
            None,
            Route::new(UdpMode::Auto, None, false),
            TcpBufferSize::default(),
        )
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
        assert_eq!(received.await.unwrap().unwrap_err(), Error::Capacity);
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
        let (mut actor, handle) = Actor::new(
            Identity::generate(),
            region,
            Some(ServerConfig::default()),
            None,
            Route::new(UdpMode::Auto, None, false),
            TcpBufferSize::default(),
        )
        .await
        .unwrap();
        let peer = Identity::generate();
        actor.add_peer(peer.public(), peer.discovery_key()).await;
        actor.peers.get_mut(&peer.public()).unwrap().verified = true;
        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = sink.local_addr().unwrap();
        let other = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let newcomer = other.local_addr().unwrap();
        let frame = seal_disco(
            &peer,
            &actor.key.discovery_key(),
            &protocol::encode_call_me_maybe(&[endpoint]),
        )
        .unwrap();
        actor.incoming(peer.public(), &frame, None).await;
        let probe = &actor.probes[&(peer.public(), endpoint)];
        let (txid, sent) = (probe.txid, probe.sent);
        let mut pong = vec![2, 0];
        pong.extend_from_slice(&txid);
        pong.extend_from_slice(&[0; 18]);
        let encrypted = seal_disco(&peer, &actor.key.discovery_key(), &pong).unwrap();
        actor.udp_packet(&encrypted, newcomer).await;
        assert_eq!(handle.path(peer.public_key()), Some(Path::Relay));
        assert!(actor.probes.contains_key(&(peer.public(), endpoint)));
        actor.incoming(peer.public(), &frame, None).await;
        assert_eq!(actor.probes[&(peer.public(), endpoint)].sent, sent);
        actor.udp_packet(&encrypted, endpoint).await;
        assert_eq!(handle.path(peer.public_key()), Some(Path::Direct(endpoint)));
        actor.paths.set(peer.public_key(), None);
        actor.probes.insert(
            (peer.public(), endpoint),
            Probe {
                txid,
                sent: Instant::now() - PROBE_TTL,
                node_bound: false,
            },
        );
        actor.udp_packet(&encrypted, endpoint).await;
        assert_eq!(handle.path(peer.public_key()), Some(Path::Relay));

        // Fill the list without sending probes to the inert filler addresses.
        // A ping from a new socket then displaces the oldest live challenge.
        actor.incoming(peer.public(), &frame, None).await;
        let delayed = actor.probes[&(peer.public(), endpoint)].txid;
        let candidates = &mut actor.peers.get_mut(&peer.public()).unwrap().candidates;
        for addr in (1..=u16::MAX)
            .map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
            .filter(|addr| *addr != endpoint && *addr != newcomer)
            .take(MAX_CANDIDATES - 1)
        {
            candidates.learn(addr);
        }
        let mut ping = vec![1, 0];
        ping.extend_from_slice(&[0; 12]);
        ping.extend_from_slice(&peer.public());
        let ping = seal_disco(&peer, &actor.key.discovery_key(), &ping).unwrap();
        actor.udp_packet(&ping, newcomer).await;
        assert!(!actor.probes.contains_key(&(peer.public(), endpoint)));
        let remaining = actor.probes[&(peer.public(), newcomer)].txid;

        let withdrawal = seal_disco(
            &peer,
            &actor.key.discovery_key(),
            &protocol::encode_call_me_maybe(&[]),
        )
        .unwrap();
        actor.incoming(peer.public(), &withdrawal, None).await;
        assert!(actor.probes.is_empty());
        for (addr, id) in [(endpoint, delayed), (newcomer, remaining)] {
            pong[2..14].copy_from_slice(&id);
            let late = seal_disco(&peer, &actor.key.discovery_key(), &pong).unwrap();
            actor.udp_packet(&late, addr).await;
            assert_eq!(handle.path(peer.public_key()), Some(Path::Relay));
        }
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
            client.close().await.unwrap();
            server.close().await.unwrap();
        })
        .await
        .expect("native transfer timed out");
    }

    #[tokio::test]
    async fn closed_tcp_retains_received_data_until_application_reads() {
        check_deferred_read(true).await;
    }

    #[tokio::test]
    async fn closing_a_drained_writer_preserves_unread_data_and_eof() {
        check_deferred_read(false).await;
    }

    async fn check_deferred_read(peer_fin: bool) {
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
            if peer_fin {
                peer.shutdown().await.unwrap();
                let mut reply = Vec::new();
                stream.read_to_end(&mut reply).await.unwrap();
                client.drain_tcp(Duration::from_secs(5)).await.unwrap();
            }
            // Without a reciprocal FIN, endpoint teardown resets the open
            // direction. The bytes preceding the acknowledged FIN still belong
            // to the reader.
            client.close().await.unwrap();
            let mut received = Vec::new();
            peer.read_to_end(&mut received).await.unwrap();
            assert_eq!(received.len(), payload.len(), "received data was truncated");
            assert!(received == payload, "received data was corrupted");
            server.close().await.unwrap();
        })
        .await
        .expect("deferred-read half-close test timed out");
    }

    #[tokio::test]
    async fn registration_churn_only_replaces_idle_peers_and_preserves_denials() {
        let (client, mut server, _listener, _dial) = pending_tcp().await;
        server.policy = Some(Admission::Any.into());
        let blocked = Identity::generate();
        let (done, _result) = oneshot::channel();
        server
            .command(Command::Access {
                peer: blocked.public_key(),
                allow: false,
                done,
            })
            .await;
        let active = client.key.public_key();
        server.add_peer(active.0, client.key.discovery_key()).await;
        let idle = Identity::generate();
        server.add_peer(idle.public(), idle.discovery_key()).await;
        let endpoint = "127.0.0.1:1234".parse().unwrap();
        server.probes.insert(
            (idle.public(), endpoint),
            Probe {
                txid: [1; 12],
                sent: Instant::now(),
                node_bound: false,
            },
        );
        let renewed = Identity::generate();
        server
            .add_peer(renewed.public(), renewed.discovery_key())
            .await;
        for peer in server.peers.values_mut() {
            peer.verified = true;
        }
        tokio::time::pause();
        tokio::time::advance(REGISTRATION_TTL).await;
        let ping =
            |peer: &Identity| protocol::encode_meow_ping(&peer.public(), &peer.discovery_key());
        server
            .incoming(renewed.public(), &ping(&renewed), None)
            .await;
        for _ in 3..MAX_PEERS {
            let peer = Identity::generate();
            server.add_peer(peer.public(), peer.discovery_key()).await;
            server.peers.get_mut(&peer.public()).unwrap().verified = true;
        }
        assert_eq!(server.paths.get(idle.public_key()), Some(Path::Relay));
        server
            .incoming(blocked.public(), &ping(&blocked), None)
            .await;
        assert_eq!(server.paths.get(blocked.public_key()), None);
        assert_eq!(server.paths.get(idle.public_key()), Some(Path::Relay));
        let replacement = Identity::generate();
        server
            .incoming(replacement.public(), &ping(&replacement), None)
            .await;
        assert_eq!(
            server.paths.get(replacement.public_key()),
            Some(Path::Relay)
        );
        assert_eq!(server.paths.get(idle.public_key()), None);
        assert!(server.probes.is_empty());
        server
            .peers
            .get_mut(&replacement.public())
            .unwrap()
            .verified = true;
        // A second new peer cannot displace the pending stream or fresh peers.
        server.incoming(idle.public(), &ping(&idle), None).await;
        assert_eq!(server.paths.get(idle.public_key()), None);
        assert_eq!(server.paths.get(active), Some(Path::Relay));
        assert_eq!(server.paths.get(renewed.public_key()), Some(Path::Relay));
        assert_eq!(server.peers.len(), MAX_PEERS);
        assert_eq!(server.links.len(), 1);
        assert!(
            !server
                .policy
                .as_ref()
                .unwrap()
                .permits(blocked.public_key())
        );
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
        client.close().await.unwrap();
        server.close().await.unwrap();
    }

    #[tokio::test]
    async fn incomplete_address_is_an_error_without_network_access() {
        let info = ConnInfo::for_key(&Identity::generate());
        assert!(Address::parse_allowing_no_psk(&info.addr().unwrap()).is_err());
    }
}
