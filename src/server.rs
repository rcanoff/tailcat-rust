// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// Adapted from spullara/tailcat-rs b24e19b; see THIRD_PARTY_NOTICES.md.
use crate::{
    Address, Admission, Error, Identity, Listener, PeerKey, PresharedKey, Region, Result,
    RuntimeStatus,
    protocol::{self, ConnInfo},
    runtime::{Actor, Command, Handle},
};
use std::{net::Ipv6Addr, time::Duration};
use tokio::sync::oneshot;

/// Server identity, admission policy and network settings. Defaults admit no peers.
#[derive(Default, Clone)]
pub struct ServerConfig {
    /// Restore a persistent identity, or generate a new one at startup if absent.
    pub key: Option<Identity>,
    /// Secret shared through the invitation. Generated per start unless disabled or supplied.
    pub preshared_key: Option<PresharedKey>,
    /// Explicit no-PSK compatibility mode. Cannot be combined with a supplied key.
    /// With [`Admission::Any`], this removes admission control for new identities.
    pub disable_preshared_key: bool,
    /// A trusted embedded relay region, mutually exclusive with a nonzero region ID.
    pub region: Option<Region>,
    /// Positive map region ID. Zero selects automatically unless a region is supplied.
    pub region_id: i64,
    /// Trusted HTTPS map URL. Ignored for embedded regions; defaults to the Tailcat map.
    pub derp_map_url: Option<String>,
    /// Which public node identities may register. Defaults to an empty allowlist.
    pub admission: Admission,
    /// Candidate discovery and direct UDP policy. Defaults to automatic discovery.
    pub udp: crate::UdpMode,
    /// Refuse loopback and link-local UDP candidates, including IPv4-mapped addresses.
    /// Defaults to false. Private LAN and IPv6 unique-local addresses remain eligible.
    pub block_local_probes: bool,
    /// Maximum pending and retained stream slots per peer, across all listeners.
    /// Defaults to 8. The endpoint still has 32 slots and each listener queues 16.
    pub max_streams_per_peer: Option<std::num::NonZeroUsize>,
    /// Local TCP buffer capacity per direction for each incoming stream (default: 1 MiB).
    pub tcp_buffer_size: crate::TcpBufferSize,
    /// Require this HTTP CONNECT proxy for relay and map requests. This
    /// overrides the UDP setting: neither direct probes nor STUN are sent.
    pub http_proxy: Option<std::net::SocketAddr>,
    /// Maximum time for interrupted streams to recover after a network change.
    /// Defaults to 60 seconds. Larger values are capped at 60 seconds.
    pub recovery_timeout: Option<Duration>,
}

/// A running endpoint that owns listeners and streams. Await [Self::close] for shutdown.
pub struct Server {
    handle: Handle,
    info: ConnInfo,
}
impl Server {
    /// Validate the configuration, connect to a relay and start the endpoint.
    /// Share [Self::address] confidentially. Use [Self::listen] to expose a virtual port.
    pub async fn start(mut config: ServerConfig) -> crate::Result<Self> {
        let key = config.key.take().unwrap_or_default();
        if config
            .preshared_key
            .as_ref()
            .is_some_and(|key| key.0 == [0; 32])
            || (config.disable_preshared_key && config.preshared_key.is_some())
        {
            return Err(Error::InvalidKey);
        }
        if config.region_id < 0 || (config.region_id != 0 && config.region.is_some()) {
            return Err(Error::InvalidRegion);
        }
        if !config.disable_preshared_key && config.preshared_key.is_none() {
            config.preshared_key = Some(PresharedKey(rand::random()));
        }
        let mut info = ConnInfo {
            preshared_key: config.preshared_key.clone(),
            server_public: key.public(),
            server_disco_public: Some(key.discovery_key()),
            region: config.region.take().into_iter().collect(),
            region_id: if config.region_id == 0 {
                -1
            } else {
                config.region_id
            },
        };
        if !info.region.is_empty() {
            info.region_id = 0;
        }
        let route =
            crate::discovery::Route::new(config.udp, config.http_proxy, config.block_local_probes);
        info.expand(config.derp_map_url.as_deref(), true, route)
            .await
            .map_err(|_| Error::MapUnavailable)?;
        let region = if info.region_id > 0 {
            info.region.pop().ok_or(Error::InvalidRegion)?
        } else {
            info.region.first().ok_or(Error::InvalidRegion)?.clone()
        };
        region.validate()?;
        if !info.region.is_empty() {
            info.validate_encoding()
                .map_err(|_| Error::InvalidAddress)?;
        }
        let recovery_timeout = config.recovery_timeout;
        let tcp_buffer_size = config.tcp_buffer_size;
        let handle = Actor::start(
            key,
            region,
            Some(config),
            None,
            route,
            recovery_timeout,
            tcp_buffer_size,
        )
        .await?;
        Ok(Self { handle, info })
    }
    /// Claim a port, or use zero to choose an available port.
    pub async fn listen(&self, port: u16) -> Result<Listener> {
        let (result, rx) = oneshot::channel();
        self.handle
            .commands
            .send(Command::Listen { port, result })
            .await
            .map_err(|_| Error::Closed)?;
        rx.await.map_err(|_| Error::Closed)?
    }
    /// Admit future connections from this identity. Previously revoked streams stay closed.
    pub async fn allow(&self, peer: PeerKey) -> Result<()> {
        self.set_access(peer, true).await
    }

    /// Locally deny this identity and discard its undelivered data before returning.
    /// This does not recall data already sent or guarantee remote notification.
    pub async fn revoke(&self, peer: PeerKey) -> Result<()> {
        self.set_access(peer, false).await
    }

    async fn set_access(&self, peer: PeerKey, allow: bool) -> Result<()> {
        let (done, rx) = oneshot::channel();
        self.handle
            .commands
            .send(Command::Access { peer, allow, done })
            .await
            .map_err(|_| Error::Closed)?;
        rx.await.map_err(|_| Error::Closed)
    }
    /// Create an invitation including the PSK when enabled. Treat it as a secret.
    pub fn address(&self) -> Address {
        Address(self.info.clone())
    }
    /// The server's public node identity, safe to compare out of band.
    pub fn public_key(&self) -> PeerKey {
        PeerKey(self.info.server_public)
    }
    /// Server address inside the tunnel, not a public Internet address.
    pub fn addr(&self) -> Ipv6Addr {
        protocol::tc_addr_for_key(&self.info.server_public)
    }
    /// Selected route for a known peer. Direct paths expire without fresh proof.
    pub fn path(&self, peer: PeerKey) -> Option<crate::Path> {
        self.handle.path(peer)
    }
    /// Snapshot of registered peers, capacity and potentially private addresses.
    pub async fn status(&self) -> Result<RuntimeStatus> {
        self.handle.status().await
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
