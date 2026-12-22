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
    /// Forward packets through the selected DERP region.
    Relay,
    /// Send UDP packets to a recently verified peer endpoint.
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
    pub(crate) block_local_probes: bool,
}
impl Route {
    pub(crate) fn new(udp: UdpMode, proxy: Option<SocketAddr>, block_local_probes: bool) -> Self {
        Self {
            udp: if proxy.is_some() {
                UdpMode::Disabled
            } else {
                udp
            },
            proxy,
            block_local_probes,
        }
    }
}

pub(crate) const MAX_CANDIDATES: usize = 32;
pub(crate) const PROBE_TTL: Duration = Duration::from_secs(3);
const DIRECT_TTL: Duration = Duration::from_secs(12);
const CANDIDATE_TTL: Duration = Duration::from_secs(60);

/// One peer's token bucket. Each probe pushes the full-refill time out by
/// one token interval, so even fractional credit survives between attempts.
#[derive(Default)]
pub(crate) struct ProbeBudget {
    full_at: Option<tokio::time::Instant>,
}

impl ProbeBudget {
    pub(crate) fn try_take(&mut self, now: tokio::time::Instant) -> bool {
        let interval = PROBE_TTL / MAX_CANDIDATES as u32;
        let full_at = self.full_at.unwrap_or(now).max(now) + interval;
        if full_at - now > PROBE_TTL {
            return false;
        }
        self.full_at = Some(full_at);
        true
    }
}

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
    /// Return whether to probe and which displaced challenge to cancel.
    pub(crate) fn learn(&mut self, addr: SocketAddr) -> (bool, Option<SocketAddr>) {
        if !usable_endpoint(addr) {
            return (false, None);
        }
        if let Some((_, seen)) = self.0.iter_mut().find(|(a, _)| *a == addr) {
            let expired = seen.elapsed() >= CANDIDATE_TTL;
            *seen = Instant::now();
            return (expired, None);
        }
        let evicted = (self.0.len() == MAX_CANDIDATES).then(|| self.0.remove(0).0);
        self.0.push((addr, Instant::now()));
        (true, evicted)
    }
    // A probe started just before candidate expiry can still be outstanding
    // when an announcement withdraws that address.
    pub(crate) fn retained_addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.0.iter().map(|(addr, _)| *addr)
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
    pub(crate) async fn bind(mode: UdpMode) -> crate::Result<Self> {
        Self::bind_on(mode, (Ipv4Addr::UNSPECIFIED, 0)).await
    }
    async fn bind_on(mode: UdpMode, addr: (Ipv4Addr, u16)) -> crate::Result<Self> {
        let mut net = Self::empty(mode);
        if mode == UdpMode::Disabled {
            return Ok(net);
        }
        let local = |_: std::io::Error| crate::Error::NetworkUnavailable;
        let udp = UdpSocket::bind(addr).await.map_err(local)?;
        configure_udp_receive_buffer(&udp).map_err(local)?;
        udp.writable().await.map_err(local)?;
        let port = udp.local_addr().map_err(local)?.port();
        net.v4 = Some(udp);
        net.v6 = bind_udp6(port).ok();
        if let Some(socket) = &net.v6 {
            configure_udp_receive_buffer(socket).map_err(local)?;
            socket.writable().await.map_err(local)?;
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
        for v6 in [false, true] {
            if v6 && self.v6.is_none() {
                continue;
            }
            let mut remaining = 3;
            for node in &region.nodes {
                let Some((host, port)) = node.stun_target(v6) else {
                    continue;
                };
                if let Ok(ip) = host.parse::<IpAddr>() {
                    if ip.is_ipv6() != v6 {
                        continue;
                    }
                    self.request(SocketAddr::new(ip, port));
                } else {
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
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
            }
        }
    }
    pub(crate) fn request(&mut self, target: SocketAddr) {
        let txid: [u8; 12] = rand::random();
        if self.send(&crate::protocol::stun_request(txid), target) {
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
    allowed_endpoint(endpoint, false)
}

pub(crate) fn allowed_endpoint(endpoint: SocketAddr, block_local_probes: bool) -> bool {
    let ip = endpoint.ip().to_canonical();
    if block_local_probes {
        let link_local = match ip {
            IpAddr::V4(ip) => ip.is_link_local(),
            IpAddr::V6(ip) => ip.is_unicast_link_local(),
        };
        if ip.is_loopback() || link_local {
            return false;
        }
    }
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
    fn strict_probes_exclude_local_addresses_but_keep_lan_candidates() {
        for ip in [
            "127.0.0.2",
            "169.254.1.2",
            "::1",
            "fe80::1",
            "febf::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.1.2",
        ] {
            let addr = SocketAddr::new(ip.parse().unwrap(), 1234);
            assert!(usable_endpoint(addr), "{ip}");
            assert!(allowed_endpoint(addr, false), "{ip}");
            assert!(!allowed_endpoint(addr, true), "{ip}");
        }
        for strict in [false, true] {
            for ip in ["10.0.0.1", "192.168.1.2", "::ffff:172.16.0.1", "fd00::1"] {
                let ip = ip.parse().unwrap();
                assert!(allowed_endpoint(SocketAddr::new(ip, 1234), strict), "{ip}");
                assert!(!allowed_endpoint(SocketAddr::new(ip, 0), strict), "{ip}");
            }
            for ip in [
                "::",
                "::ffff:0.0.0.0",
                "224.0.0.1",
                "ff02::1",
                "::ffff:255.255.255.255",
            ] {
                let addr = SocketAddr::new(ip.parse().unwrap(), 1234);
                assert!(!allowed_endpoint(addr, strict), "{ip}");
            }
        }
    }

    #[test]
    fn probe_budget_refills_fractionally_and_caps_idle_credit_per_peer() {
        let start = tokio::time::Instant::now();
        let mut peer = ProbeBudget::default();
        let mut other = ProbeBudget::default();
        for _ in 0..MAX_CANDIDATES {
            assert!(peer.try_take(start));
        }
        assert!(!peer.try_take(start));
        assert!(other.try_take(start));

        let interval = PROBE_TTL / MAX_CANDIDATES as u32;
        let tick = Duration::from_nanos(1);
        assert!(!peer.try_take(start + interval - tick));
        assert!(peer.try_take(start + interval));
        assert!(!peer.try_take(start + interval));
        assert!(peer.try_take(start + interval * 2 + interval / 2));
        assert!(!peer.try_take(start + interval * 3 - tick));
        assert!(peer.try_take(start + interval * 3));

        for now in [start + interval * 3 + PROBE_TTL, start + PROBE_TTL * 10] {
            for _ in 0..MAX_CANDIDATES {
                assert!(peer.try_take(now));
            }
            assert!(!peer.try_take(now));
        }
    }

    #[tokio::test]
    async fn a_port_in_use_is_a_local_network_failure_not_a_relay_failure() {
        let held = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = (Ipv4Addr::LOCALHOST, held.local_addr().unwrap().port());
        assert!(matches!(
            Network::bind_on(UdpMode::Auto, addr).await,
            Err(crate::Error::NetworkUnavailable)
        ));
        let disabled = Network::bind_on(UdpMode::Disabled, addr).await.unwrap();
        assert!(disabled.v4.is_none() && disabled.v6.is_none());
    }

    #[tokio::test]
    async fn only_eligible_nodes_consume_each_familys_stun_budget() {
        let mut net = Network::bind(UdpMode::StunOnly).await.unwrap();
        let v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut region = Region::default();
        let disabled = crate::Node {
            host_name: "127.0.0.1".into(),
            stun_port: -1,
            ..Default::default()
        };
        region
            .nodes
            .extend([disabled.clone(), disabled.clone(), disabled]);
        let v6 = if net.v6.is_some() {
            Some(UdpSocket::bind("[::1]:0").await.unwrap())
        } else {
            None
        };
        for socket in [&v4].into_iter().chain(v6.iter()) {
            let addr = socket.local_addr().unwrap();
            let node = crate::Node {
                host_name: addr.ip().to_string(),
                ipv4: if addr.is_ipv4() { "" } else { "none" }.into(),
                ipv6: if addr.is_ipv6() { "" } else { "none" }.into(),
                stun_port: addr.port().into(),
                ..Default::default()
            };
            region.nodes.extend(std::iter::repeat_n(node, 4));
        }
        net.resolve(&region);
        assert!(net.lookups.is_empty());
        for socket in [&v4].into_iter().chain(v6.iter()) {
            let addr = socket.local_addr().unwrap();
            assert_eq!(net.requests.values().filter(|&&a| a == addr).count(), 3);
            let mut request = [0; 64];
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(1), socket.recv_from(&mut request))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(
                &request[..n],
                &crate::protocol::stun_request(request[8..20].try_into().unwrap())
            );
        }
    }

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
        assert_eq!(candidates.retained_addresses().next(), Some(addr));
        assert_eq!(candidates.learn(addr), (true, None));
        assert_eq!(candidates.addresses().next(), Some(addr));
    }
}
