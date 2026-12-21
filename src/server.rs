// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// Adapted from spullara/tailcat-rs b24e19b; see THIRD_PARTY_NOTICES.md.
use crate::{
    Address, Admission, Error, Identity, Listener, PeerKey, Region, Result, RuntimeStatus,
    protocol::{self, ConnInfo},
    runtime::{Actor, Command, Handle, connection_error},
};
use std::{net::Ipv6Addr, time::Duration};
use tokio::sync::oneshot;

#[derive(Default, Clone)]
pub struct ServerConfig {
    pub key: Option<Identity>,
    pub preshared_key: Option<[u8; 32]>,
    pub disable_preshared_key: bool,
    pub region: Option<Region>,
    pub region_id: i64,
    pub derp_map_url: Option<String>,
    pub admission: Admission,
    pub udp: crate::UdpMode,
    /// Local TCP buffer capacity per direction for each incoming stream (default: 1 MiB).
    pub tcp_buffer_size: crate::TcpBufferSize,
    /// Require this HTTP CONNECT proxy for relay and map requests. This
    /// overrides the UDP setting: neither direct probes nor STUN are sent.
    pub http_proxy: Option<std::net::SocketAddr>,
    /// Maximum time for interrupted streams to recover after a network change.
    /// Defaults to 60 seconds. Larger values are capped at 60 seconds.
    pub recovery_timeout: Option<Duration>,
}

pub struct Server {
    handle: Handle,
    info: ConnInfo,
}
impl Server {
    pub async fn start(mut config: ServerConfig) -> crate::Result<Self> {
        let key = config.key.take().unwrap_or_default();
        if config.preshared_key == Some([0; 32])
            || (config.disable_preshared_key && config.preshared_key.is_some())
        {
            return Err(Error::InvalidKey);
        }
        if config.region_id < 0 || (config.region_id != 0 && config.region.is_some()) {
            return Err(Error::InvalidRegion);
        }
        let psk = (!config.disable_preshared_key)
            .then(|| config.preshared_key.unwrap_or_else(rand::random));
        config.preshared_key = psk;
        let mut info = ConnInfo {
            preshared_key: psk,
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
        let route = crate::discovery::Route::new(config.udp, config.http_proxy);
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
            info.addr().map_err(|_| Error::InvalidAddress)?;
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
        .await
        .map_err(connection_error)?;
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
    pub fn address(&self) -> Address {
        Address(self.info.clone())
    }
    pub fn public_key(&self) -> PeerKey {
        PeerKey(self.info.server_public)
    }
    pub fn addr(&self) -> Ipv6Addr {
        protocol::tc_addr_for_key(&self.info.server_public)
    }
    /// Selected route for a known peer. Direct paths expire without fresh proof.
    pub fn path(&self, peer: PeerKey) -> Option<crate::Path> {
        self.handle.path(peer)
    }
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
