// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// Adapted from src/{wire,derp,protocol,runtime}.rs; see ../THIRD_PARTY_NOTICES.md.
use crate::{
    Check,
    tcp::{Connection, Role},
};
use boringtun::{
    noise::{Tunn, TunnResult},
    x25519::{PublicKey, StaticSecret},
};
use crypto_box::{
    SalsaBox, SecretKey,
    aead::{Aead, AeadCore},
};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use sha2::Sha256;
use std::{collections::VecDeque, time::Duration};
use wasm_bindgen::prelude::*;
use web_time::Instant;

fn tunnel(key: StaticSecret, peer: [u8; 32], psk: Option<[u8; 32]>, role: Role) -> Tunn {
    // Only the dialer sends keepalives, so the two sides do not start rekeys together.
    let keepalive = (role != Role::Listen).then_some(25);
    let index = rand::random::<u32>() >> 8;
    Tunn::new(key, peer.into(), psk, keepalive, index, None)
}

#[wasm_bindgen]
pub struct Identity(StaticSecret);
#[wasm_bindgen]
impl Identity {
    pub fn generate() -> Self {
        let mut bytes = crate::secret().to_bytes();
        bytes[0] &= 248;
        bytes[31] &= 127;
        bytes[31] |= 64;
        Self(bytes.into())
    }
    pub fn public(&self) -> Vec<u8> {
        PublicKey::from(&self.0).as_bytes().to_vec()
    }
    pub fn start(&self, offer: &[u8]) -> Check<Session> {
        if offer.len() != 64 {
            return Err("offer");
        }
        let peer: [u8; 32] = offer[..32].try_into().unwrap();
        let psk: [u8; 32] = offer[32..].try_into().unwrap();
        if peer == [0; 32] || psk == [0; 32] {
            return Err("offer");
        }
        self.session(peer, Some(psk), Role::Proof)
    }
    /// `peer` is the only public key this session talks to. One side listens, the other dials.
    pub fn pair(&self, peer: &[u8], listen: bool) -> Check<Session> {
        let peer: [u8; 32] = peer.try_into().map_err(|_| "peer")?;
        if peer == [0; 32] || peer == *PublicKey::from(&self.0).as_bytes() {
            return Err("peer");
        }
        self.session(peer, None, if listen { Role::Listen } else { Role::Dial })
    }
}
impl Identity {
    fn session(&self, peer: [u8; 32], psk: Option<[u8; 32]>, role: Role) -> Check<Session> {
        let key = self.0.to_bytes();
        let mut mac = Hmac::<Sha256>::new_from_slice(&key).map_err(|_| "identity")?;
        mac.update(b"github.com/tailscale/tailcat disco key v1");
        let disco = StaticSecret::from(<[u8; 32]>::from(mac.finalize().into_bytes()));
        Ok(Session {
            key: SecretKey::from(key),
            node: PublicKey::from(&self.0).to_bytes(),
            disco: PublicKey::from(&disco).to_bytes(),
            peer,
            tunnel: tunnel(self.0.clone(), peer, psk, role),
            phase: Phase::Greeting,
            output: VecDeque::new(),
            start: Instant::now(),
            tcp: None,
            role,
            pings: 0,
            pinged: Instant::now(),
            gone: false,
        })
    }
}

enum Phase {
    Greeting,
    Auth(Box<SalsaBox>),
    Register,
    Connected,
}
#[wasm_bindgen]
pub struct Session {
    key: SecretKey,
    node: [u8; 32],
    disco: [u8; 32],
    peer: [u8; 32],
    tunnel: Tunn,
    phase: Phase,
    output: VecDeque<Vec<u8>>,
    start: Instant,
    tcp: Option<Connection>,
    role: Role,
    pings: u8,
    pinged: Instant,
    gone: bool,
}
impl Session {
    fn enqueue(&mut self, kind: u8, body: &[u8]) -> Check<()> {
        if self.output.len() >= 16 || body.len() > 2048 {
            return Err("capacity");
        }
        let mut frame = Vec::with_capacity(body.len() + 5);
        frame.push(kind);
        frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
        frame.extend_from_slice(body);
        self.output.push_back(frame);
        Ok(())
    }
    fn send(&mut self, packet: &[u8]) -> Check<()> {
        if self.role != Role::Proof && self.output.len() >= 16 {
            return Ok(()); // Dropped whole, as on any lossy link: TCP or a timer resends it.
        }
        let mut body = self.peer.to_vec();
        body.extend_from_slice(packet);
        self.enqueue(4, &body)
    }
    fn register(&mut self) -> Check<()> {
        let mut ping = b"meow\x01".to_vec();
        ping.extend_from_slice(&self.node);
        ping.extend_from_slice(&self.disco);
        self.pings += 1;
        self.pinged = Instant::now();
        self.send(&ping)
    }
    fn connect(&mut self) -> Check<()> {
        if self.role == Role::Listen {
            // BoringTun expires an idle tunnel by age, so start its clock when the peer arrives.
            self.tunnel = tunnel(self.key.to_bytes().into(), self.peer, None, self.role);
        }
        self.tcp = Some(Connection::new(&self.node, &self.peer, self.role)?);
        self.phase = Phase::Connected;
        Ok(())
    }
    fn network(&mut self, packet: &[u8]) -> Check<()> {
        if !packet.starts_with(&self.peer) {
            return Ok(());
        }
        let packet = &packet[32..];
        if self.role == Role::Listen
            && packet.len() >= 69
            && packet.starts_with(b"meow\x01")
            && packet[5..37] == self.peer
        {
            if matches!(self.phase, Phase::Register) {
                self.connect()?;
            }
            // Answer repeats too: the previous acknowledgement may have been lost.
            return self.send(b"meow\x02");
        }
        if matches!(self.phase, Phase::Register) {
            if self.role != Role::Listen && packet == b"meow\x02" {
                self.connect()?;
            }
            return Ok(());
        }
        if !matches!(self.phase, Phase::Connected)
            || packet.starts_with(b"meow")
            || packet.starts_with(b"TS\xf0\x9f\x92\xac")
        {
            return Ok(());
        }
        let mut buf = [0; 2048];
        let mut input = packet;
        // The packet itself, up to 256 packets BoringTun queued during a handshake, then Done.
        for _ in 0..258 {
            match self.tunnel.decapsulate(None, input, &mut buf) {
                TunnResult::WriteToNetwork(frame) => self.send(frame)?,
                TunnResult::WriteToTunnelV6(ip, _) => {
                    return self.tcp.as_mut().ok_or("state")?.input(ip);
                }
                TunnResult::Done => return Ok(()),
                // Stale, repeated or forged packets must not end a live session.
                TunnResult::Err(_) if self.role != Role::Proof => return Ok(()),
                _ => return Err("tunnel"),
            }
            input = &[];
        }
        Err("capacity")
    }
}
#[wasm_bindgen]
impl Session {
    pub fn frame(&mut self, kind: u8, body: &[u8]) -> Check<()> {
        if body.len() > 65568 {
            return Err("capacity");
        }
        match (&self.phase, kind) {
            (Phase::Greeting, 1)
                if body.len() >= 40 && body.starts_with(b"DERP\xf0\x9f\x94\x91") =>
            {
                let remote: [u8; 32] = body[8..40].try_into().unwrap();
                if remote == [0; 32] {
                    return Err("greeting");
                }
                let cipher = SalsaBox::new(&remote.into(), &self.key);
                let nonce = SalsaBox::generate_nonce(&mut OsRng);
                let mut data = self.node.to_vec();
                data.extend_from_slice(&nonce);
                let info = &br#"{"version":2,"CanAckPings":true,"AppName":"tailcat-client"}"#[..];
                data.extend(cipher.encrypt(&nonce, info).map_err(|_| "auth")?);
                self.enqueue(2, &data)?;
                self.phase = Phase::Auth(Box::new(cipher));
            }
            (Phase::Auth(cipher), 3) if body.len() >= 40 => {
                let info = cipher
                    .decrypt(body[..24].into(), &body[24..])
                    .map_err(|_| "auth")?;
                let _: serde_json::Value = serde_json::from_slice(&info).map_err(|_| "auth")?;
                self.enqueue(7, &[1])?;
                if self.role != Role::Listen {
                    self.register()?;
                }
                self.phase = Phase::Register;
            }
            (Phase::Register | Phase::Connected, 5) if body.len() >= 32 => self.network(body)?,
            (_, 0x12) if body.len() == 8 => self.enqueue(0x13, body)?,
            // Reason 0 is a disconnect; others only mean the peer has not arrived yet.
            (Phase::Connected, 8)
                if self.role != Role::Proof
                    && body.starts_with(&self.peer)
                    && body.get(32).is_none_or(|&reason| reason == 0) =>
            {
                self.gone = true;
            }
            (_, 6) | (Phase::Connected | Phase::Register, 8 | 0x14) => (),
            _ => return Err("derp"),
        }
        Ok(())
    }
    pub fn tick(&mut self) -> Check<()> {
        let Some(tcp) = &mut self.tcp else {
            if self.role == Role::Dial
                && matches!(self.phase, Phase::Register)
                && self.pinged.elapsed() >= Duration::from_secs(1)
            {
                if self.pings >= 30 {
                    return Err("register");
                }
                self.register()?;
            }
            return Ok(());
        };
        // One tick adds at most 9 frames; wait for the caller to drain instead of dropping them.
        if self.role != Role::Proof && self.output.len() >= 8 {
            return Ok(());
        }
        tcp.poll(self.start.elapsed().as_millis() as i64)?;
        let mut buf = [0; 2048];
        while let Some(ip) = self.tcp.as_mut().and_then(Connection::output) {
            match self.tunnel.encapsulate(&ip, &mut buf) {
                TunnResult::WriteToNetwork(packet) => self.send(packet)?,
                TunnResult::Done => (),
                _ => return Err("encrypt"),
            }
        }
        match self.tunnel.update_timers(&mut buf) {
            TunnResult::WriteToNetwork(packet) => self.send(packet)?,
            TunnResult::Done => (),
            _ => return Err("timer"),
        }
        Ok(())
    }
    pub fn drain(&mut self) -> Option<Vec<u8>> {
        self.output.pop_front()
    }
    /// The relay accepted this identity. A listener can now be dialed.
    pub fn ready(&self) -> bool {
        matches!(self.phase, Phase::Register | Phase::Connected)
    }
    pub fn connected(&self) -> bool {
        !self.gone && self.tcp.as_ref().is_some_and(Connection::connected)
    }
    /// Returns how many bytes were accepted; 0 means try again after a later tick.
    pub fn write(&mut self, data: &[u8]) -> Check<usize> {
        if self.gone {
            return Err("closed");
        }
        self.tcp.as_mut().map_or(Ok(0), |t| t.write(data))
    }
    /// Returns buffered bytes first, and an error only once a closed connection is empty.
    pub fn read(&mut self) -> Check<Option<Vec<u8>>> {
        let data = self.tcp.as_mut().map_or(Ok(None), Connection::read)?;
        if data.is_none() && self.gone {
            return Err("closed");
        }
        Ok(data)
    }
    pub fn stage(&self) -> String {
        match self.phase {
            Phase::Greeting => "greeting",
            Phase::Auth(_) => "auth",
            Phase::Register => "register",
            Phase::Connected => "tcp",
        }
        .into()
    }
    pub fn received(&self) -> usize {
        self.tcp.as_ref().map_or(0, |t| t.received)
    }
    pub fn reads(&self) -> usize {
        self.tcp.as_ref().map_or(0, |t| t.reads)
    }
    pub fn done(&self) -> bool {
        self.tcp.as_ref().is_some_and(|t| t.done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relay(from: &mut Session, to: &mut Session) {
        from.tick().unwrap();
        while let Some(frame) = from.drain() {
            assert_eq!((frame[0], &frame[5..37]), (4, &to.node[..]));
            to.frame(5, &[&from.node[..], &frame[37..]].concat())
                .unwrap();
            to.tick().unwrap();
        }
    }

    fn transfer(from: &mut Session, to: &mut Session, data: &[u8]) {
        let start = Instant::now();
        let (mut sent, mut received) = (0, Vec::new());
        while received.len() < data.len() {
            assert!(start.elapsed() < Duration::from_secs(20), "stalled");
            sent += from.write(&data[sent..]).unwrap();
            relay(from, to);
            while let Some(chunk) = to.read().unwrap() {
                received.extend(chunk);
            }
            relay(to, from);
        }
        assert!(received == data);
    }

    #[test]
    fn pair_streams_messages_both_ways_until_the_peer_leaves() {
        let (a, b) = (Identity::generate(), Identity::generate());
        assert!(a.pair(&a.public(), true).is_err());
        let mut server = a.pair(&b.public(), true).unwrap();
        let mut client = b.pair(&a.public(), false).unwrap();
        assert!(!server.ready());
        server.phase = Phase::Register;
        client.phase = Phase::Register;
        assert!(server.ready());

        let stranger = Identity::generate().public();
        let ping = [&stranger[..], b"meow\x01", &stranger, &[0; 32]].concat();
        server.frame(5, &ping).unwrap();
        assert_eq!(server.stage(), "register");

        client.register().unwrap();
        let message: Vec<u8> = (0..1 << 20).map(|i: u32| (i % 251) as u8).collect();
        for _ in 0..2 {
            transfer(&mut client, &mut server, &message);
            transfer(&mut server, &mut client, b"ack");
        }
        assert!(client.connected() && server.connected());

        let node = client.node;
        server.frame(8, &[&node[..], &[1]].concat()).unwrap();
        assert!(server.connected());
        server.frame(8, &[&node[..], &[0]].concat()).unwrap();
        assert_eq!(server.read(), Err("closed"));
    }
}
