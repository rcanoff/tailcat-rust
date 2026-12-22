// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// Adapted from spullara/tailcat-rs b24e19b; see THIRD_PARTY_NOTICES.md.
use crate::{
    Address, Error, Identity, PeerKey, PingResult, Result, RuntimeStatus, Stream,
    runtime::{Actor, Command, Handle},
};
use std::time::Duration;
use tokio::sync::oneshot;

/// Approval applies only to the immutable invitation supplied at construction.
pub struct ClientConfig {
    address: Address,
    approved: bool,
    /// Candidate discovery and direct UDP policy. Defaults to automatic discovery.
    pub udp: crate::UdpMode,
    /// Refuse loopback and link-local UDP candidates, including IPv4-mapped addresses.
    /// Defaults to false. Private LAN and IPv6 unique-local addresses remain eligible.
    pub block_local_probes: bool,
    /// Local TCP buffer capacity per direction for each dialed stream (default: 1 MiB).
    pub tcp_buffer_size: crate::TcpBufferSize,
    /// Require this HTTP CONNECT proxy for relay and map requests. This
    /// overrides the UDP setting: neither direct probes nor STUN are sent.
    pub http_proxy: Option<std::net::SocketAddr>,
    /// Maximum time for interrupted streams to recover after a network change.
    /// Defaults to 60 seconds. Larger values are capped at 60 seconds.
    pub recovery_timeout: Option<Duration>,
    /// The client identity to register. Replace the fresh default for persistent pairing.
    pub identity: Identity,
    /// Trusted HTTPS map URL for region IDs. Defaults to the Tailcat public map.
    pub derp_map_url: Option<String>,
}

impl ClientConfig {
    /// Prepare a fresh client identity. Embedded relay destinations start unapproved.
    pub fn new(address: Address) -> Self {
        Self {
            address,
            approved: false,
            udp: crate::UdpMode::Auto,
            block_local_probes: false,
            tcp_buffer_size: crate::TcpBufferSize::default(),
            http_proxy: None,
            recovery_timeout: None,
            identity: Identity::generate(),
            derp_map_url: None,
        }
    }

    /// Call only after checking every node from Address::embedded_region,
    /// including IP overrides, ports and certificate names or pins.
    pub fn approve_embedded(mut self) -> Self {
        self.approved = true;
        self
    }
}

/// A running client for one server. Drop requests cancellation; await close to join it.
pub struct Client {
    handle: Handle,
    public_key: PeerKey,
}
impl Client {
    /// Start the endpoint and wait for a discovery reply via the relay.
    /// This does not prove that the PSK matches or a service is listening.
    /// Use [Self::dial] for an authenticated TCP stream. Check embedded relay
    /// destinations independently before [ClientConfig::approve_embedded].
    pub async fn connect(config: ClientConfig) -> crate::Result<Self> {
        if config.address.embedded_region().is_some() && !config.approved {
            return Err(Error::UnapprovedRelay);
        }
        let mut info = config.address.0;
        let route =
            crate::discovery::Route::new(config.udp, config.http_proxy, config.block_local_probes);
        info.expand(config.derp_map_url.as_deref(), false, route)
            .await
            .map_err(|_| Error::MapUnavailable)?;
        let region = info.region.pop().ok_or(Error::InvalidRegion)?;
        region.validate()?;
        let key = config.identity;
        let public_key = key.public_key();
        let handle = Actor::start(
            key,
            region,
            None,
            Some(info),
            route,
            config.recovery_timeout,
            config.tcp_buffer_size,
        )
        .await?;
        let client = Self { handle, public_key };
        client.ping().await?;
        Ok(client)
    }
    /// Public node identity to register with the server, not a discovery key.
    pub fn public_key(&self) -> PeerKey {
        self.public_key
    }
    /// Selected route for a known peer. Direct paths expire without fresh proof.
    pub fn path(&self, peer: PeerKey) -> Option<crate::Path> {
        self.handle.path(peer)
    }
    /// Snapshot of local capacity, peer counters and potentially private addresses.
    pub async fn status(&self) -> Result<RuntimeStatus> {
        self.handle.status().await
    }
    /// Time a discovery reply through the relay without opening a service.
    pub async fn ping(&self) -> Result<Duration> {
        Ok(self.do_ping(false).await?.latency)
    }
    /// Probe peer discovery over the selected path. Requires UDP discovery on both peers.
    /// Establishes tunnel authentication first if necessary, without opening a service.
    pub async fn disco_ping(&self) -> Result<PingResult> {
        self.do_ping(true).await
    }
    async fn do_ping(&self, disco: bool) -> Result<PingResult> {
        let (tx, rx) = oneshot::channel();
        self.handle
            .commands
            .send(Command::Ping { disco, result: tx })
            .await
            .map_err(|_| Error::Closed)?;
        tokio::time::timeout(Duration::from_secs(10), rx)
            .await
            .map_err(|_| Error::DiscoveryFailed)?
            .map_err(|_| Error::Closed)?
    }
    /// Open a TCP stream to this server. Dropping the pending future cancels it.
    pub async fn dial(&self, port: u16) -> Result<Stream> {
        if port == 0 {
            return Err(Error::InvalidPort);
        }
        let (result, rx) = oneshot::channel();
        self.handle
            .commands
            .send(Command::Dial { port, result })
            .await
            .map_err(|_| Error::Closed)?;
        tokio::time::timeout(Duration::from_secs(20), rx)
            .await
            .map_err(|_| Error::TimedOut)?
            .map_err(|_| Error::Closed)?
    }
    /// Wait for all local TCP writers to finish and earlier queued relay writes
    /// to be processed. The timeout covers the whole call, not remote delivery.
    /// An interrupted relay write is reported by the next drain as [`Error::RelayUnavailable`].
    pub async fn drain_tcp(&self, timeout: Duration) -> Result<()> {
        self.handle.drain(timeout).await
    }
    /// Notify the endpoint after a wake or route change. Returns once old
    /// routes are invalidated and recovery has been scheduled, not after a dial.
    pub async fn network_changed(&self) -> Result<()> {
        self.handle.network_changed().await
    }
    /// Cancel outstanding operations, join the endpoint and release its sockets.
    pub async fn close(self) -> Result<()> {
        self.handle.close().await
    }
}
