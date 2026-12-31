// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// Adapted from src/runtime.rs and src/protocol.rs; see ../THIRD_PARTY_NOTICES.md.
use super::Check;
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{self, State},
    time::Instant,
    wire::{HardwareAddress, IpCidr, IpProtocol, Ipv6Packet, TcpPacket},
};
use std::{collections::VecDeque, io::Read, net::Ipv6Addr};

fn address(key: &[u8; 32]) -> Ipv6Addr {
    let mut ip = [0; 16];
    ip[..6].copy_from_slice(&[0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0]);
    ip[6..].copy_from_slice(&key[..10]);
    ip.into()
}

pub struct Connection {
    device: Packets,
    iface: Interface,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
    local: Ipv6Addr,
    remote: Ipv6Addr,
    graceful_close: bool,
    tail: VecDeque<u8>,
}
impl Connection {
    pub fn new(node: &[u8; 32], peer: &[u8; 32], port: u16) -> Check<Self> {
        Self::open(node, peer, port, false)
    }
    pub fn listen(node: &[u8; 32], peer: &[u8; 32], port: u16) -> Check<Self> {
        Self::open(node, peer, port, true)
    }
    pub fn accepted(&self) -> bool {
        matches!(
            self.sockets.get::<tcp::Socket>(self.handle).state(),
            State::Established | State::CloseWait
        )
    }
    fn open(node: &[u8; 32], peer: &[u8; 32], port: u16, listening: bool) -> Check<Self> {
        let local = address(node);
        let remote = address(peer);
        let mut device = Packets::default();
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = rand::random();
        let mut iface = Interface::new(config, &mut device, Instant::from_millis(0));
        iface.update_ip_addrs(|ips| ips.push(IpCidr::new(local.into(), 128)).unwrap());
        iface
            .routes_mut()
            .add_default_ipv6_route(local)
            .map_err(|_| "route")?;
        let buffer = || tcp::SocketBuffer::new(vec![0; 4096]);
        let mut socket = tcp::Socket::new(buffer(), buffer());
        socket.set_ack_delay(None);
        socket.set_nagle_enabled(false);
        socket.set_congestion_control(tcp::CongestionControl::Cubic);
        if listening {
            socket.listen((local, port)).map_err(|_| "listen")?;
        } else {
            socket
                .connect(
                    iface.context(),
                    (remote, port),
                    (local, rand::random::<u16>() | 0x8000),
                )
                .map_err(|_| "connect")?;
        }
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(socket);
        Ok(Self {
            device,
            iface,
            sockets,
            handle,
            local,
            remote,
            graceful_close: false,
            tail: VecDeque::new(),
        })
    }
    pub fn input(&mut self, data: &[u8]) -> Check<()> {
        let ip = Ipv6Packet::new_checked(data).map_err(|_| "packet")?;
        if ip.src_addr() != self.remote
            || ip.dst_addr() != self.local
            || ip.next_header() != IpProtocol::Tcp
            || data.len() > 1280
        {
            return Err("packet");
        }
        if self.device.input.is_some() {
            return Err("capacity");
        }
        self.device.input = Some(data.to_vec());
        Ok(())
    }
    pub fn poll(&mut self, millis: i64) -> Check<()> {
        let now = Instant::from_millis(millis);
        // Both a final ACK and an RST close LastAck. Only one packet can enter per poll.
        let last_ack = self.sockets.get::<tcp::Socket>(self.handle).state() == State::LastAck;
        let final_ack = last_ack
            && self.device.input.as_deref().is_some_and(|packet| {
                let ip = Ipv6Packet::new_unchecked(packet);
                TcpPacket::new_checked(ip.payload()).is_ok_and(|tcp| tcp.ack() && !tcp.rst())
            });
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        let socket = self.sockets.get_mut::<tcp::Socket>(self.handle);
        if socket.state() == State::TimeWait {
            // Both FINs arrived. Expiry clears the receive ring, so keep its unread tail.
            self.graceful_close = true;
            if socket.can_recv() {
                let mut tail = vec![0; socket.recv_queue()];
                socket.recv_slice(&mut tail).map_err(|_| "receive")?;
                self.tail = tail.into();
            }
        }
        if socket.state() == State::Closed && !self.graceful_close {
            if final_ack {
                self.graceful_close = true;
                return Ok(());
            }
            return Err("reset");
        }
        Ok(())
    }
    pub fn write(&mut self, data: &[u8]) -> Check<usize> {
        let socket = self.sockets.get_mut::<tcp::Socket>(self.handle);
        match socket.state() {
            State::SynSent => Ok(0),
            State::Established | State::CloseWait => socket.send_slice(data).map_err(|_| "send"),
            _ => Err("finished"),
        }
    }
    pub fn finish(&mut self) -> bool {
        let socket = self.sockets.get_mut::<tcp::Socket>(self.handle);
        match socket.state() {
            State::Established | State::CloseWait => socket.close(),
            State::FinWait2 | State::TimeWait => return true,
            State::Closed => return self.graceful_close,
            _ => {}
        }
        false
    }
    pub fn read(&mut self, buf: &mut [u8]) -> Check<Option<usize>> {
        let socket = self.sockets.get_mut::<tcp::Socket>(self.handle);
        if buf.is_empty() {
            return Err("empty-buffer");
        }
        if !self.tail.is_empty() {
            return self.tail.read(buf).map(Some).map_err(|_| "receive");
        }
        if socket.can_recv() {
            return socket.recv_slice(buf).map(Some).map_err(|_| "receive");
        }
        match socket.state() {
            State::Closed if self.graceful_close => Ok(Some(0)),
            State::Closing | State::TimeWait | State::CloseWait | State::LastAck => Ok(Some(0)),
            _ => Ok(None),
        }
    }
    pub fn output(&mut self) -> Option<Vec<u8>> {
        self.device.output.pop_front()
    }
}

#[derive(Default)]
struct Packets {
    input: Option<Vec<u8>>,
    output: VecDeque<Vec<u8>>,
}
struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);
impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0; len];
        let result = f(&mut buf);
        self.0.push_back(buf);
        result
    }
}
impl Device for Packets {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        if self.output.len() >= 8 {
            return None;
        }
        self.input.take().map(|p| (Rx(p), Tx(&mut self.output)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        (self.output.len() < 8).then_some(Tx(&mut self.output))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1280;
        c.max_burst_size = Some(8);
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transfer(from: &mut Connection, to: &mut Connection) -> Check<()> {
        while let Some(packet) = from.output() {
            to.input(&packet)?;
            to.poll(0)?;
        }
        Ok(())
    }

    fn connected() -> (Connection, Connection) {
        let mut client = Connection::new(&[1; 32], &[2; 32], 4433).unwrap();
        let mut peer = Connection::listen(&[2; 32], &[1; 32], 4433).unwrap();
        client.poll(0).unwrap();
        transfer(&mut client, &mut peer).unwrap();
        transfer(&mut peer, &mut client).unwrap();
        transfer(&mut client, &mut peer).unwrap();
        (client, peer)
    }

    fn finished_client() -> (Connection, Connection) {
        let (mut client, mut peer) = connected();
        assert!(!client.finish());
        client.poll(0).unwrap();
        transfer(&mut client, &mut peer).unwrap();
        transfer(&mut peer, &mut client).unwrap();
        assert!(client.finish());
        (client, peer)
    }

    fn peer_first() -> (Connection, Connection) {
        let (mut client, mut peer) = connected();
        assert_eq!(peer.write(b"reply"), Ok(5));
        assert!(!peer.finish());
        peer.poll(0).unwrap();
        transfer(&mut peer, &mut client).unwrap();
        transfer(&mut client, &mut peer).unwrap();
        assert!(peer.finish());
        assert!(!client.finish());
        assert_eq!(
            client.sockets.get::<tcp::Socket>(client.handle).state(),
            State::LastAck
        );
        (client, peer)
    }

    #[test]
    fn drain_after_final_ack() {
        let (mut client, mut peer) = peer_first();
        client.poll(0).unwrap();
        assert!(!client.finish());
        transfer(&mut client, &mut peer).unwrap();
        transfer(&mut peer, &mut client).unwrap();
        assert!(client.finish());
        assert_eq!(
            client.sockets.get::<tcp::Socket>(client.handle).state(),
            State::Closed
        );
        client.poll(1).unwrap();
        let mut buf = [0; 2];
        for expected in b"reply".chunks(2) {
            assert_eq!(client.read(&mut buf), Ok(Some(expected.len())));
            assert_eq!(&buf[..expected.len()], expected);
        }
        assert_eq!(client.read(&mut buf), Ok(Some(0)));
    }

    #[test]
    fn reset_during_last_ack() {
        let (mut client, mut peer) = peer_first();
        peer.sockets.get_mut::<tcp::Socket>(peer.handle).abort();
        assert_eq!(peer.poll(0), Err("reset"));
        assert_eq!(transfer(&mut peer, &mut client), Err("reset"));
    }

    #[test]
    fn delayed_read_after_time_wait() {
        let (mut client, mut peer) = finished_client();
        let reply: Vec<u8> = (0..4095).map(|n| (n % 251) as u8).collect();
        assert_eq!(peer.write(&reply), Ok(reply.len()));
        assert!(!peer.finish());
        peer.poll(0).unwrap();
        for _ in 0..4 {
            transfer(&mut peer, &mut client).unwrap();
            transfer(&mut client, &mut peer).unwrap();
        }
        let state = |c: &Connection| c.sockets.get::<tcp::Socket>(c.handle).state();
        assert_eq!(state(&client), State::TimeWait);
        client.poll(9_999).unwrap();
        assert_eq!(state(&client), State::TimeWait);
        assert_eq!(client.poll(10_001), Ok(()));
        assert_eq!(state(&client), State::Closed);
        client.poll(20_000).unwrap();
        assert!(client.finish());
        let mut buf = [0; 7];
        for expected in reply.chunks(buf.len()) {
            assert_eq!(client.read(&mut buf), Ok(Some(expected.len())));
            assert_eq!(&buf[..expected.len()], expected);
        }
        assert_eq!(client.read(&mut buf), Ok(Some(0)));
        assert_eq!(client.read(&mut buf), Ok(Some(0)));
    }

    #[test]
    fn reset_after_finish_before_peer_fin() {
        let (mut client, mut peer) = finished_client();
        assert_eq!(peer.write(b"partial"), Ok(7));
        peer.poll(0).unwrap();
        transfer(&mut peer, &mut client).unwrap();
        peer.sockets.get_mut::<tcp::Socket>(peer.handle).abort();
        assert_eq!(peer.poll(0), Err("reset"));
        assert_eq!(transfer(&mut peer, &mut client), Err("reset"));
    }
}
