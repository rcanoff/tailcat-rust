// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// Adapted from spullara/tailcat-rs b24e19b; see THIRD_PARTY_NOTICES.md.
use crate::{
    Address, Error, Identity, PeerKey, PingResult, Result, RuntimeStatus, Stream,
    runtime::{Actor, Command, Handle, connection_error},
};
use std::time::Duration;
use tokio::sync::oneshot;

/// Approval applies only to the immutable invitation supplied at construction.
pub struct ClientConfig {
    address: Address,
    approved: bool,
    pub udp: crate::UdpMode,
    pub identity: Identity,
    pub derp_map_url: Option<String>,
}

impl ClientConfig {
    pub fn new(address: Address) -> Self {
        Self {
            address,
            approved: false,
            udp: crate::UdpMode::Auto,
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

pub struct Client {
    handle: Handle,
    public_key: PeerKey,
}
impl Client {
    pub async fn connect(config: ClientConfig) -> crate::Result<Self> {
        if config.address.embedded_region().is_some() && !config.approved {
            return Err(Error::UnapprovedRelay);
        }
        let mut info = config.address.0;
        info.expand(config.derp_map_url.as_deref(), false, config.udp)
            .await
            .map_err(|_| Error::MapUnavailable)?;
        let region = info.region.pop().ok_or(Error::InvalidRegion)?;
        region.validate()?;
        let key = config.identity;
        let public_key = key.public_key();
        let handle = Actor::start(key, region, None, Some(info), config.udp)
            .await
            .map_err(connection_error)?;
        let client = Self { handle, public_key };
        client.ping().await?;
        Ok(client)
    }
    pub fn public_key(&self) -> PeerKey {
        self.public_key
    }
    /// Selected route for a known peer. Direct paths expire without fresh proof.
    pub fn path(&self, peer: PeerKey) -> Option<crate::Path> {
        self.handle.path(peer)
    }
    pub async fn status(&self) -> Result<RuntimeStatus> {
        self.handle.status().await
    }
    pub async fn ping(&self) -> Result<Duration> {
        Ok(self.do_ping(false).await?.latency)
    }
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
            .map_err(|_| Error::DiscoveryFailed)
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
    pub async fn drain_tcp(&self, timeout: Duration) -> Result<()> {
        self.handle.drain(timeout).await
    }
    pub async fn close(&self) {
        self.handle.close().await;
    }
}
