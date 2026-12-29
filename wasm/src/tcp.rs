// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// Adapted from src/runtime.rs and src/protocol.rs; see ../THIRD_PARTY_NOTICES.md.
use super::Check;
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{self, State},
    time::Instant,
    wire::{HardwareAddress, IpCidr, IpProtocol, Ipv6Packet},
};
use std::{collections::VecDeque, net::Ipv6Addr};

fn address(key: &[u8; 32]) -> Ipv6Addr {
    let mut ip = [0; 16];
    ip[..6].copy_from_slice(&[0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0]);
    ip[6..].copy_from_slice(&key[..10]);
    ip.into()
}

#[derive(Clone, Copy, PartialEq)]
pub enum Role {
    /// The fixed ping/pong exchange with the native receiver.
    Proof,
    /// One stream from the browser client.
    Listen,
    /// Stands in for that client: it registers once and fails on any bad packet.
    #[cfg(test)]
    Dial,
}

pub struct Connection {
    device: Packets,
    iface: Interface,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
    local: Ipv6Addr,
    remote: Ipv6Addr,
    role: Role,
    sent: bool,
    pub received: usize,
    pub reads: usize,
    pub done: bool,
}
impl Connection {
    pub fn new(node: &[u8; 32], peer: &[u8; 32], role: Role) -> Check<Self> {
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
        let size = if role == Role::Listen { 32768 } else { 4096 };
        let buffer = || tcp::SocketBuffer::new(vec![0; size]);
        let mut socket = tcp::Socket::new(buffer(), buffer());
        socket.set_ack_delay(None);
        socket.set_nagle_enabled(false);
        socket.set_congestion_control(tcp::CongestionControl::Cubic);
        if role == Role::Listen {
            socket.listen((local, 4433)).map_err(|_| "listen")?;
        } else {
            socket
                .connect(
                    iface.context(),
                    (remote, 4433),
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
            role,
            sent: false,
            received: 0,
            reads: 0,
            done: false,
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
        // A full window is 27 packets. Past the bound, drop whole packets: TCP resends them.
        if self.device.input.len() < 32 {
            self.device.input.push_back(data.to_vec());
        }
        Ok(())
    }
    pub fn poll(&mut self, millis: i64) -> Check<()> {
        let now = Instant::from_millis(millis);
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        if self.role != Role::Proof {
            return Ok(());
        }
        let socket = self.sockets.get_mut::<tcp::Socket>(self.handle);
        if socket.state() == State::Closed {
            return Err("reset");
        }
        if !self.sent && socket.can_send() {
            if socket.send_slice(b"ping\n").map_err(|_| "send")? != 5 {
                return Err("send");
            }
            socket.close();
            self.sent = true;
        }
        if socket.can_recv() {
            let mut chunk = [0; 6];
            let n = socket.recv_slice(&mut chunk).map_err(|_| "receive")?;
            if b"pong\n".get(self.received..self.received + n) != Some(&chunk[..n]) {
                return Err("unexpected");
            }
            self.received += n;
            self.reads += 1;
        }
        if matches!(
            socket.state(),
            State::Closing | State::TimeWait | State::CloseWait | State::LastAck
        ) && !socket.can_recv()
        {
            if !self.sent || self.received != 5 {
                return Err("incomplete");
            }
            self.done = true;
        }
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        Ok(())
    }
    fn opening(&self) -> bool {
        matches!(
            self.sockets.get::<tcp::Socket>(self.handle).state(),
            State::Listen | State::SynSent | State::SynReceived
        )
    }
    pub fn connected(&self) -> bool {
        self.sockets.get::<tcp::Socket>(self.handle).may_send()
    }
    pub fn write(&mut self, data: &[u8]) -> Check<usize> {
        if self.opening() {
            return Ok(0);
        }
        let socket = self.sockets.get_mut::<tcp::Socket>(self.handle);
        socket.send_slice(data).map_err(|_| "closed")
    }
    pub fn read(&mut self) -> Check<Option<Vec<u8>>> {
        if self.opening() {
            return Ok(None);
        }
        let socket = self.sockets.get_mut::<tcp::Socket>(self.handle);
        if socket.can_recv() {
            return socket
                .recv(|data| (data.len(), Some(data.to_vec())))
                .map_err(|_| "closed");
        }
        if socket.may_recv() {
            Ok(None)
        } else {
            Err("closed")
        }
    }
    pub fn output(&mut self) -> Option<Vec<u8>> {
        self.device.output.pop_front()
    }
}

#[derive(Default)]
struct Packets {
    input: VecDeque<Vec<u8>>,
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
        self.input
            .pop_front()
            .map(|p| (Rx(p), Tx(&mut self.output)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        (self.output.len() < 8).then_some(Tx(&mut self.output))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1280;
        c
    }
}
