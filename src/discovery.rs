// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// Adapted from spullara/tailcat-rs b24e19b; see THIRD_PARTY_NOTICES.md.
//! Peer discovery: routing decisions, candidate lifetime and local UDP mappings.
use crate::{PeerKey, Region};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, task::JoinSet};

/// The selected data path, not a guarantee of application delivery.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Path {
    Relay,
    Direct(SocketAddr),
}

/// Which UDP endpoints may be announced to an authenticated peer.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpMode {
    /// Try local interfaces and mappings learned from approved STUN nodes.
    #[default]
    Auto,
    /// Omit the interface list. Still send and receive peer probes.
    StunOnly,
    /// Do not bind a UDP socket, send probes or advertise endpoints.
    Disabled,
}

/// Resolve once before map selection so STUN, direct UDP and later reconnects
/// cannot bypass an explicitly required proxy.
#[derive(Clone, Copy)]
pub(crate) struct Route {
    pub(crate) udp: UdpMode,
    pub(crate) proxy: Option<SocketAddr>,
}
impl Route {
    pub(crate) fn new(udp: UdpMode, proxy: Option<SocketAddr>) -> Self {
        Self {
            udp: if proxy.is_some() {
                UdpMode::Disabled
            } else {
                udp
            },
            proxy,
        }
    }
}

pub(crate) const MAX_CANDIDATES: usize = 32;
pub(crate) const PROBE_TTL: Duration = Duration::from_secs(3);
const DIRECT_TTL: Duration = Duration::from_secs(12);
const CANDIDATE_TTL: Duration = Duration::from_secs(60);

type DirectRoute = Option<(SocketAddr, Instant)>;
/// Only the actor writes this table. The status API and packet routing share
/// the same expiry decision, even when called between two maintenance ticks.
#[derive(Clone, Default)]
pub(crate) struct Paths(Arc<RwLock<HashMap<PeerKey, DirectRoute>>>);
impl Paths {
    pub(crate) fn remove(&self, peer: PeerKey) {
        self.0.write().unwrap().remove(&peer);
    }
    pub(crate) fn set(&self, key: PeerKey, endpoint: Option<SocketAddr>) {
        self.0
            .write()
            .unwrap()
            .insert(key, endpoint.map(|e| (e, Instant::now())));
    }
    pub(crate) fn get(&self, key: PeerKey) -> Option<Path> {
        Some(match *self.0.read().unwrap().get(&key)? {
            Some((addr, seen)) if seen.elapsed() < DIRECT_TTL => Path::Direct(addr),
            _ => Path::Relay,
        })
    }
    pub(crate) fn direct(&self, key: PeerKey) -> Option<SocketAddr> {
        match self.get(key)? {
            Path::Direct(addr) => Some(addr),
            Path::Relay => None,
        }
    }
}

#[derive(Default)]
pub(crate) struct Candidates(Vec<(SocketAddr, Instant)>);
impl Candidates {
    pub(crate) fn learn(&mut self, addr: SocketAddr) -> bool {
        if !usable_endpoint(addr) {
            return false;
        }
        if let Some((_, seen)) = self.0.iter_mut().find(|(a, _)| *a == addr) {
            let expired = seen.elapsed() >= CANDIDATE_TTL;
            *seen = Instant::now();
            return expired;
        }
        if self.0.len() == MAX_CANDIDATES {
            self.0.remove(0);
        }
        self.0.push((addr, Instant::now()));
        true
    }
    pub(crate) fn addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.0
            .iter()
            .filter(|(_, t)| t.elapsed() < CANDIDATE_TTL)
            .map(|(a, _)| *a)
    }
}

// A TCP window can arrive as a burst of encrypted UDP packets. Small socket
// defaults drop these bursts before the actor can receive them.
const UDP_RECEIVE_BUFFER_SIZE: usize = 512 * 1024;

pub(crate) struct Network {
    pub(crate) mode: UdpMode,
    pub(crate) v4: Option<UdpSocket>,
    pub(crate) v6: Option<UdpSocket>,
    local: Vec<SocketAddr>,
    observed: [Option<(SocketAddr, Instant)>; 2],
    pub(crate) lookups: JoinSet<Option<SocketAddr>>,
    requests: HashMap<[u8; 12], SocketAddr>,
}
impl Network {
    pub(crate) fn empty(mode: UdpMode) -> Self {
        Self {
            mode,
            v4: None,
            v6: None,
            local: Vec::new(),
            observed: [None; 2],
            lookups: JoinSet::new(),
            requests: HashMap::new(),
        }
    }
    pub(crate) async fn bind(mode: UdpMode) -> std::io::Result<Self> {
        let mut net = Self::empty(mode);
        if mode == UdpMode::Disabled {
            return Ok(net);
        }
        let udp = UdpSocket::bind("0.0.0.0:0").await?;
        configure_udp_receive_buffer(&udp)?;
        udp.writable().await?;
        let port = udp.local_addr()?.port();
        net.v4 = Some(udp);
        net.v6 = bind_udp6(port).ok();
        if let Some(socket) = &net.v6 {
            configure_udp_receive_buffer(socket)?;
            socket.writable().await?;
        }
        if mode == UdpMode::Auto
            && let Ok(interfaces) = if_addrs::get_if_addrs()
        {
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
                        IpAddr::V6(ip) => net.v6.is_some() && !ip.is_unicast_link_local(),
                    }
                {
                    remember_endpoint(&mut net.local, SocketAddr::new(ip, port));
                }
            }
        }
        Ok(net)
    }
    pub(crate) async fn recv(
        socket: &Option<UdpSocket>,
        buf: &mut [u8],
    ) -> std::io::Result<(usize, SocketAddr)> {
        match socket {
            Some(socket) => socket.recv_from(buf).await,
            None => std::future::pending().await,
        }
    }
    pub(crate) fn send(&self, packet: &[u8], addr: SocketAddr) -> bool {
        let socket = if addr.is_ipv4() { &self.v4 } else { &self.v6 };
        socket
            .as_ref()
            .is_some_and(|s| s.try_send_to(packet, addr).is_ok())
    }
    pub(crate) fn endpoints(&self) -> Vec<SocketAddr> {
        let mut endpoints = self.local.clone();
        for (addr, seen) in self.observed.iter().flatten() {
            if seen.elapsed() < CANDIDATE_TTL {
                remember_endpoint(&mut endpoints, *addr);
            }
        }
        endpoints
    }
    pub(crate) fn resolve(&mut self, region: &Region) {
        if self.mode == UdpMode::Disabled || !self.lookups.is_empty() {
            return;
        }
        self.requests.clear();
        for node in region.nodes.iter().take(3) {
            for v6 in [false, true] {
                if v6 && self.v6.is_none() {
                    continue;
                }
                let Some((host, port)) = node.stun_target(v6) else {
                    continue;
                };
                if let Ok(ip) = host.parse::<IpAddr>() {
                    if ip.is_ipv6() == v6 {
                        self.request(SocketAddr::new(ip, port));
                    }
                    continue;
                }
                let host = host.to_owned();
                self.lookups.spawn(async move {
                    tokio::time::timeout(
                        Duration::from_secs(2),
                        tokio::net::lookup_host((host, port)),
                    )
                    .await
                    .ok()?
                    .ok()?
                    .find(|a| a.is_ipv6() == v6)
                });
            }
        }
    }
    pub(crate) fn request(&mut self, target: SocketAddr) {
        let txid: [u8; 12] = rand::random();
        let mut packet = [0u8; 20];
        packet[..8].copy_from_slice(&[0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
        packet[8..].copy_from_slice(&txid);
        if self.send(&packet, target) {
            self.requests.insert(txid, target);
        }
    }
    pub(crate) fn binding(&mut self, data: &[u8], src: SocketAddr) -> bool {
        if data.len() < 20 || data[0..2] != [1, 1] || data[4..8] != [0x21, 0x12, 0xa4, 0x42] {
            return false;
        }
        let txid: &[u8; 12] = data[8..20].try_into().unwrap();
        if self.requests.get(txid) != Some(&src) {
            return false;
        }
        let Some(endpoint) =
            parse_stun(data).filter(|a| a.is_ipv6() == src.is_ipv6() && usable_endpoint(*a))
        else {
            return false;
        };
        self.requests.remove(txid);
        let slot = &mut self.observed[usize::from(src.is_ipv6())];
        let changed = slot.is_none_or(|(addr, _)| addr != endpoint);
        *slot = Some((endpoint, Instant::now()));
        changed
    }
}

pub(crate) fn usable_endpoint(endpoint: SocketAddr) -> bool {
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
pub(crate) fn remember_endpoint(endpoints: &mut Vec<SocketAddr>, endpoint: SocketAddr) -> bool {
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

fn parse_stun(data: &[u8]) -> Option<SocketAddr> {
    let mut offset = 20;
    let length = 20 + u16::from_be_bytes([*data.get(2)?, *data.get(3)?]) as usize;
    if length > data.len() {
        return None;
    }
    let data = &data[..length];
    while offset + 4 <= length {
        let kind = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let size = u16::from_be_bytes([data[offset + 2], data[offset + 3]]) as usize;
        offset += 4;
        let b = data.get(offset..offset + size)?;
        if kind == 0x20 && size >= 4 {
            let port = u16::from_be_bytes([b[2], b[3]]) ^ 0x2112;
            let ip = match (b[1], size) {
                (1, 8) => IpAddr::V4(Ipv4Addr::new(
                    b[4] ^ 0x21,
                    b[5] ^ 0x12,
                    b[6] ^ 0xa4,
                    b[7] ^ 0x42,
                )),
                (2, 20) => {
                    let mut addr = [0; 16];
                    for i in 0..16 {
                        addr[i] = b[4 + i] ^ data[4 + i];
                    }
                    IpAddr::V6(addr.into())
                }
                _ => return None,
            };
            return Some(SocketAddr::new(ip, port));
        }
        offset += (size + 3) & !3;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expired_route_falls_back_while_unconfirmed_candidates_age_out() {
        let key = crate::Identity::generate().public_key();
        let addr = "127.0.0.1:1234".parse().unwrap();
        let routes = Paths::default();
        routes
            .0
            .write()
            .unwrap()
            .insert(key, Some((addr, Instant::now() - DIRECT_TTL)));
        assert_eq!(routes.get(key), Some(Path::Relay));
        let mut candidates = Candidates(vec![(addr, Instant::now() - CANDIDATE_TTL)]);
        assert_eq!(candidates.addresses().next(), None);
        assert!(candidates.learn(addr));
        assert_eq!(candidates.addresses().next(), Some(addr));
    }
}
