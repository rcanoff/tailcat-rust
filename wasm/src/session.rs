// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// Browser driver adapted from src/{derp,runtime}.rs; see ../NOTICE.
use crate::{
    Check, PeerKey,
    protocol::{self, PresharedKey},
    tcp::Connection,
    wire,
};
use boringtun::{
    noise::{Tunn, TunnResult, errors::WireGuardError},
    x25519::StaticSecret,
};
use std::{cell::Cell, collections::VecDeque};
use wasm_bindgen::prelude::*;
use web_time::Instant;

#[wasm_bindgen]
pub struct Identity(pub(crate) protocol::Identity, Cell<u32>);
#[wasm_bindgen]
impl Identity {
    pub fn generate() -> Self {
        Self(protocol::Identity::generate(), Cell::new(rand::random()))
    }
    pub fn from_secret(bytes: &mut [u8]) -> Check<Self> {
        let key = bytes
            .try_into()
            .map_err(|_| "peer")
            .and_then(|secret| protocol::Identity::from_secret(secret).map_err(|_| "peer"));
        bytes.fill(0);
        key.map(|key| Self(key, Cell::new(rand::random())))
    }
    pub fn export_secret(&self) -> js_sys::Uint8Array {
        let secret = zeroize::Zeroizing::new(self.0.export_secret());
        js_sys::Uint8Array::from(&secret[..])
    }
    pub fn public(&self) -> Vec<u8> {
        self.0.public().to_vec()
    }
    pub fn discovery(&self) -> Check<Vec<u8>> {
        Ok(self.0.discovery_key().to_vec())
    }
    pub fn listen(&self, material: &mut [u8], port: u16) -> Check<Session> {
        let session = self.session(material, port, true);
        material.fill(0);
        session
    }
    pub fn start(&self, offer: &mut [u8]) -> Check<Session> {
        let session = self.session(offer, 0, false);
        offer.fill(0);
        session
    }
}
impl Identity {
    fn session(&self, offer: &[u8], port: u16, listening: bool) -> Check<Session> {
        if offer.len() != 64 || (listening && port == 0) {
            return Err("offer");
        }
        let peer = PeerKey::from_bytes(offer[..32].try_into().unwrap()).map_err(|_| "offer")?;
        let psk = PresharedKey::from(<[u8; 32]>::try_from(&offer[32..]).unwrap());
        if psk.0 == [0; 32] {
            return Err("offer");
        }
        let secret = StaticSecret::from(self.0.export_secret());
        let node = self.0.public_key();
        if listening
            && (peer == node
                || !secret
                    .diffie_hellman(&peer.to_bytes().into())
                    .was_contributory())
        {
            return Err("peer");
        }
        // BoringTun uses the low 24 bits. Stepping them keeps every session's receive
        // indexes distinct, so a late packet can never match a later session.
        // shortcut: repeats after 2^24 opens, refuse to open if an identity can get there.
        let index = self.1.get();
        self.1.set(index.wrapping_add(1));
        Ok(Session {
            key: self.0.clone(),
            node: node.to_bytes(),
            disco: self.0.discovery_key(),
            listening,
            peer: peer.to_bytes(),
            port,
            index: index & 0xff_ffff,
            psk,
            tunnel: None,
            phase: Phase::Greeting,
            output: VecDeque::new(),
            start: Instant::now(),
            tcp: None,
        })
    }
}

enum Phase {
    Greeting,
    Auth([u8; 32]),
    Idle,
    Register,
    Connected,
}
#[wasm_bindgen]
pub struct Session {
    key: protocol::Identity,
    node: [u8; 32],
    disco: [u8; 32],
    peer: [u8; 32],
    port: u16,
    listening: bool,
    index: u32,
    psk: PresharedKey,
    tunnel: Option<Tunn>,
    phase: Phase,
    output: VecDeque<Vec<u8>>,
    start: Instant,
    tcp: Option<Connection>,
}

#[cfg(target_arch = "wasm32")]
impl Drop for Session {
    fn drop(&mut self) {
        // NoiseParams wipes its live key, but moving Tunn into the JS-owned
        // session leaves stack copies (14 KiB deep in the release build).
        zeroize::zeroize_stack::<32768>();
    }
}

impl Session {
    fn enqueue(&mut self, kind: u8, body: &[u8]) -> Check<()> {
        if self.output.len() >= 16 || body.len() > 2048 {
            return Err("capacity");
        }
        let mut frame = Vec::with_capacity(body.len() + 5);
        frame.extend_from_slice(&wire::encode_frame_header(kind, body).map_err(|_| "capacity")?);
        frame.extend_from_slice(body);
        self.output.push_back(frame);
        Ok(())
    }
    fn send(&mut self, packet: &[u8]) -> Check<()> {
        let mut body = self.peer.to_vec();
        body.extend_from_slice(packet);
        self.enqueue(4, &body)
    }
    // BoringTun starts its handshake expiry clock at construction. An idle
    // relay or listener must not spend that budget before a peer registers.
    fn registered(&mut self, tcp: Connection) {
        self.tunnel = Some(Tunn::new(
            StaticSecret::from(self.key.export_secret()),
            self.peer.into(),
            Some(self.psk.0),
            (!self.listening).then_some(25),
            self.index,
            None,
        ));
        self.psk.0.fill(0);
        self.tcp = Some(tcp);
        self.phase = Phase::Connected;
    }

    fn network(&mut self, packet: &[u8]) -> Check<()> {
        if self.listening && packet[32..].starts_with(b"meow\x01") && packet.len() >= 101 {
            let Some((sender, _)) = protocol::parse_meow_ping(&packet[32..]) else {
                return Ok(());
            };
            if sender != packet[..32] {
                return Ok(());
            }
            if sender != self.peer {
                return if matches!(self.phase, Phase::Register) {
                    Err("denied")
                } else {
                    Ok(())
                };
            }
            if matches!(self.phase, Phase::Register) {
                self.registered(Connection::listen(&self.node, &self.peer, self.port)?);
            }
            return self.send(&protocol::encode_meowed());
        }
        if !packet.starts_with(&self.peer) {
            return Ok(());
        }
        let packet = &packet[32..];
        if matches!(self.phase, Phase::Register) {
            if !self.listening && packet.len() == 5 && protocol::is_meowed_packet(packet) {
                self.registered(Connection::new(&self.node, &self.peer, self.port)?);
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
        if packet.len() > buf.len() {
            return Err("capacity");
        }
        let mut input = packet;
        for _ in 0..16 {
            match self
                .tunnel
                .as_mut()
                .ok_or("state")?
                .decapsulate(None, input, &mut buf)
            {
                TunnResult::WriteToNetwork(frame) => self.send(frame)?,
                TunnResult::WriteToTunnelV6(ip, _) => {
                    return self.tcp.as_mut().ok_or("state")?.input(ip);
                }
                TunnResult::Done => return Ok(()),
                // Late packets for an earlier session of this identity match no current index.
                TunnResult::Err(
                    WireGuardError::NoCurrentSession
                    | WireGuardError::WrongIndex
                    | WireGuardError::UnexpectedPacket,
                ) => return Ok(()),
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
        if body.len() > wire::MAX_PACKET + 32 {
            return Err("capacity");
        }
        wire::check_frame_length(body.len()).map_err(|_| "capacity")?;
        match (&self.phase, kind) {
            (Phase::Greeting, 1) if body.len() >= 40 && body.starts_with(wire::DERP_MAGIC) => {
                let remote: [u8; 32] = body[8..40].try_into().unwrap();
                if remote == [0; 32] {
                    return Err("greeting");
                }
                let mut data = self.node.to_vec();
                let info = &br#"{"version":2,"CanAckPings":true,"AppName":"tailcat-client"}"#[..];
                data.extend(wire::seal_box(&self.key.0, &remote, info).map_err(|_| "auth")?);
                self.enqueue(2, &data)?;
                self.phase = Phase::Auth(remote);
            }
            (Phase::Auth(remote), 3) if body.len() >= 40 => {
                let info = wire::open_box(&self.key.0, remote, body).map_err(|_| "auth")?;
                let _: serde_json::Value = serde_json::from_slice(&info).map_err(|_| "auth")?;
                self.enqueue(7, &[1])?;
                self.phase = if self.listening {
                    Phase::Register
                } else {
                    Phase::Idle
                };
            }
            (Phase::Idle, 5) if body.len() >= 32 => (),
            (Phase::Register | Phase::Connected, 5) if body.len() >= 32 => self.network(body)?,
            (_, 0x12) if body.len() == 8 => self.enqueue(0x13, body)?,
            (_, 6) | (Phase::Idle | Phase::Connected | Phase::Register, 8 | 0x14) => (),
            _ => return Err("derp"),
        }
        Ok(())
    }
    pub fn dial(&mut self, port: u32) -> Check<()> {
        if !matches!(self.phase, Phase::Idle) {
            return Err("capacity");
        }
        self.port = u16::try_from(port).ok().filter(|&p| p != 0).ok_or("port")?;
        self.send(&protocol::encode_meow_ping(&self.node, &self.disco))?;
        self.phase = Phase::Register;
        Ok(())
    }
    pub fn tick(&mut self) -> Check<()> {
        let Some(tcp) = &mut self.tcp else {
            return Ok(());
        };
        tcp.poll(self.start.elapsed().as_millis() as i64)?;
        let mut buf = [0; 2048];
        while let Some(ip) = self.tcp.as_mut().and_then(Connection::output) {
            match self
                .tunnel
                .as_mut()
                .ok_or("state")?
                .encapsulate(&ip, &mut buf)
            {
                TunnResult::WriteToNetwork(packet) => self.send(packet)?,
                TunnResult::Done => (),
                _ => return Err("encrypt"),
            }
        }
        match self.tunnel.as_mut().ok_or("state")?.update_timers(&mut buf) {
            TunnResult::WriteToNetwork(packet) => self.send(packet)?,
            TunnResult::Done => (),
            _ => return Err("timer"),
        }
        Ok(())
    }
    pub fn drain(&mut self) -> Option<Vec<u8>> {
        self.output.pop_front()
    }
    pub fn stage(&self) -> String {
        match self.phase {
            Phase::Greeting => "greeting",
            Phase::Auth(_) => "auth",
            Phase::Idle => "idle",
            Phase::Connected if self.tcp.as_ref().is_some_and(Connection::accepted) => {
                if self.listening {
                    "accepted"
                } else {
                    "established"
                }
            }
            Phase::Register => "register",
            Phase::Connected => "tcp",
        }
        .into()
    }
    pub fn write(&mut self, data: &[u8]) -> Check<usize> {
        self.tcp.as_mut().map_or(Ok(0), |tcp| tcp.write(data))
    }
    pub fn finish_writing(&mut self) -> bool {
        self.tcp.as_mut().is_some_and(Connection::finish)
    }
    pub fn read(&mut self, buf: &mut [u8]) -> Check<Option<usize>> {
        self.tcp.as_mut().map_or(Ok(None), |tcp| tcp.read(buf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boringtun::x25519::PublicKey;
    use crypto_box::{
        SalsaBox, SecretKey,
        aead::{Aead, AeadCore},
    };
    use rand::rngs::OsRng;

    struct Peer {
        key: StaticSecret,
        psk: [u8; 32],
        tunnel: Tunn,
    }
    impl Peer {
        fn new(browser: &Identity) -> Self {
            let key = crate::secret();
            let psk = crate::secret().to_bytes();
            let public = PublicKey::from(browser.0.public());
            let tunnel = Tunn::new(key.clone(), public, Some(psk), None, 1, None);
            Self { key, psk, tunnel }
        }
        fn public(&self) -> [u8; 32] {
            PublicKey::from(&self.key).to_bytes()
        }
        fn listen(&self, browser: &Identity, port: u16) -> Connection {
            let node = browser.0.public();
            Connection::listen(&self.public(), &node, port).unwrap()
        }
        /// Authenticates to a relay and registers with this peer.
        fn open(&self, browser: &Identity, port: u16) -> Session {
            let mut offer = self.public().to_vec();
            offer.extend_from_slice(&self.psk);
            let mut session = browser.start(&mut offer).unwrap();
            Self::authenticate(&mut session);
            session.dial(port.into()).unwrap();
            assert_eq!(session.drain().unwrap()[0], 4);
            session.frame(5, &self.relayed(b"meow\x02")).unwrap();
            assert_eq!(session.stage(), "tcp");
            session
        }
        fn authenticate(session: &mut Session) {
            let relay = SecretKey::from(crate::secret().to_bytes());
            let mut greeting = b"DERP\xf0\x9f\x94\x91".to_vec();
            greeting.extend_from_slice(relay.public_key().as_bytes());
            session.frame(1, &greeting).unwrap();
            let cipher = SalsaBox::new(&session.node.into(), &relay);
            let nonce = SalsaBox::generate_nonce(&mut OsRng);
            let mut info = nonce.to_vec();
            info.extend(cipher.encrypt(&nonce, &b"{}"[..]).unwrap());
            session.frame(3, &info).unwrap();
            assert_eq!(session.drain().unwrap()[0], 2);
            assert_eq!(session.drain().unwrap()[0], 7);
        }
        fn idle(&self, browser: &Identity) -> Session {
            let mut offer = [self.public(), self.psk].concat();
            let mut session = browser.start(&mut offer).unwrap();
            Self::authenticate(&mut session);
            session
        }
        fn relayed(&self, packet: &[u8]) -> Vec<u8> {
            let mut body = self.public().to_vec();
            body.extend_from_slice(packet);
            body
        }
        /// Encrypts everything the native connection wants to send.
        fn output(&mut self, tcp: &mut Connection) -> Vec<Vec<u8>> {
            let mut buf = [0; 2048];
            let mut packets = vec![];
            while let Some(ip) = tcp.output() {
                match self.tunnel.encapsulate(&ip, &mut buf) {
                    TunnResult::WriteToNetwork(packet) => packets.push(packet.to_vec()),
                    _ => panic!("peer encrypt"),
                }
            }
            packets.iter().map(|packet| self.relayed(packet)).collect()
        }
        /// Decrypts all queued browser frames, returning handshake replies.
        fn input(&mut self, session: &mut Session, tcp: &mut Connection) -> Check<Vec<Vec<u8>>> {
            let mut replies = vec![];
            while let Some(frame) = session.drain() {
                let mut buf = [0; 2048];
                assert_eq!((frame[0], &frame[5..37]), (4, &self.public()[..]));
                match self.tunnel.decapsulate(None, &frame[37..], &mut buf) {
                    TunnResult::WriteToNetwork(packet) => replies.push(packet.to_vec()),
                    TunnResult::WriteToTunnelV6(ip, _) => {
                        tcp.input(ip)?;
                        tcp.poll(0)?;
                    }
                    TunnResult::Done => (),
                    _ => panic!("peer decrypt"),
                }
            }
            Ok(replies.iter().map(|packet| self.relayed(packet)).collect())
        }
        /// Exchanges packets until idle, returning every packet sent to the browser.
        fn settle(&mut self, session: &mut Session, tcp: &mut Connection) -> Vec<Vec<u8>> {
            let mut sent = vec![];
            for _ in 0..8 {
                session.tick().unwrap();
                let mut packets = self.input(session, tcp).unwrap();
                tcp.poll(0).unwrap();
                packets.extend(self.output(tcp));
                for packet in packets {
                    session.frame(5, &packet).unwrap();
                    session.tick().unwrap();
                    sent.push(packet);
                }
            }
            sent
        }
    }
    #[test]
    fn authenticated_idle_is_silent() {
        let browser = Identity::generate();
        let mut session = Peer::new(&browser).idle(&browser);
        session.tick().unwrap();
        assert!(session.drain().is_none());
        assert_eq!(session.stage(), "idle");
    }

    #[test]
    fn idle_ignores_peer_frames() {
        let browser = Identity::generate();
        let peer = Peer::new(&browser);
        let mut session = peer.idle(&browser);
        for packet in [
            &b"meow\x02"[..],
            &protocol::encode_meow_ping(&peer.public(), &[1; 32]),
            &[1; 148],
            b"discovery",
        ] {
            session.frame(5, &peer.relayed(packet)).unwrap();
            assert_eq!(session.stage(), "idle");
            assert!(session.drain().is_none());
        }
    }

    #[test]
    fn dial_registers_once() {
        let browser = Identity::generate();
        let mut session = Peer::new(&browser).idle(&browser);
        session.dial(65535).unwrap();
        let frame = session.drain().unwrap();
        assert_eq!(&frame[37..42], b"meow\x01");
        assert_eq!(session.dial(1), Err("capacity"));
        assert!(session.drain().is_none());
    }

    #[test]
    fn invalid_dial_is_silent() {
        let browser = Identity::generate();
        let mut session = Peer::new(&browser).idle(&browser);
        for port in [0, 65536, u32::MAX] {
            assert_eq!(session.dial(port), Err("port"));
            assert!(session.drain().is_none());
        }
    }

    #[test]
    fn dial_requires_tcp_handshake() {
        let browser = Identity::generate();
        let mut peer = Peer::new(&browser);
        let mut session = peer.open(&browser, 4433);
        session.tick().unwrap();
        assert_eq!(session.stage(), "tcp");
        peer.settle(&mut session, &mut peer.listen(&browser, 4433));
        assert_eq!(session.stage(), "established");
    }

    #[test]
    fn dial_reset_before_establishment() {
        let browser = Identity::generate();
        let mut peer = Peer::new(&browser);
        let mut session = peer.open(&browser, 4433);
        let mut wrong = peer.listen(&browser, 4434);
        for _ in 0..8 {
            if session.tick() == Err("reset") {
                assert_eq!(session.stage(), "tcp");
                return;
            }
            let mut replies = peer.input(&mut session, &mut wrong).unwrap();
            replies.extend(peer.output(&mut wrong));
            for packet in replies {
                session.frame(5, &packet).unwrap();
            }
        }
        panic!("no reset");
    }

    #[test]
    fn listener_registration_filters_senders() {
        let browser = Identity::generate();
        let listed = Peer::new(&browser);
        let unlisted = Peer::new(&browser).public();
        let listen = || {
            let mut material = [listed.public(), listed.psk].concat();
            let mut session = browser.listen(&mut material, 4433).unwrap();
            Peer::authenticate(&mut session);
            session
        };
        let ping = |sender: [u8; 32]| [&sender[..], b"meow\x01", &sender, &[1; 32]].concat();
        let valid = ping(listed.public());
        let mut no_disco = ping(unlisted);
        no_disco[69..].fill(0);
        let mut mismatch = ping(unlisted);
        mismatch[..32].copy_from_slice(&listed.public());
        let mut truncated = ping(unlisted);
        truncated.pop();
        let mut wrong_version = ping(unlisted);
        wrong_version[36] = 3;

        let mut session = listen();
        for (case, packet) in [
            ("zero discovery", no_disco),
            ("mismatched sender", mismatch),
            ("truncated", truncated),
            ("wrong version", wrong_version),
            ("zero sender", ping([0; 32])),
        ] {
            assert_eq!(session.frame(5, &packet), Ok(()), "{case}");
            assert_eq!(session.stage(), "register", "{case}");
            assert!(session.drain().is_none(), "{case}");
        }
        session.frame(5, &valid).unwrap();
        assert_eq!(session.stage(), "tcp");
        assert_eq!(&session.drain().unwrap()[37..], b"meow\x02");
        assert_eq!(listen().frame(5, &ping(unlisted)), Err("denied"));
    }

    /// Returns bytes readable now and whether EOF followed them.
    fn drain(mut read: impl FnMut(&mut [u8]) -> Check<Option<usize>>) -> (Vec<u8>, bool) {
        let (mut data, mut buf) = (vec![], [0; 7]);
        loop {
            match read(&mut buf).unwrap() {
                Some(0) => return (data, true),
                Some(n) => data.extend_from_slice(&buf[..n]),
                None => return (data, false),
            }
        }
    }

    #[test]
    fn reopen_discards_prior_session_packets() {
        let browser = Identity::generate();
        let mut peer = Peer::new(&browser);

        let mut old_tcp = peer.listen(&browser, 4433);
        let mut old = peer.open(&browser, 4433);
        let mut stale = peer.settle(&mut old, &mut old_tcp);
        assert_eq!(old.write(b"old request"), Ok(11));
        old.finish_writing();
        stale.extend(peer.settle(&mut old, &mut old_tcp));
        let mut operations = vec![drain(|buf| old_tcp.read(buf))];
        assert_eq!(old_tcp.write(b"old partial "), Ok(12));
        stale.extend(peer.settle(&mut old, &mut old_tcp));
        assert_eq!(
            drain(|buf| old.read(buf)),
            (b"old partial ".to_vec(), false)
        );
        // The rest of the reply is still in flight when the browser goes away.
        assert_eq!(old_tcp.write(b"old rest"), Ok(8));
        old_tcp.poll(0).unwrap();
        let delayed = peer.output(&mut old_tcp);
        assert_eq!(delayed.len(), 1);
        stale.extend(delayed);
        drop(old);

        // Distinct service ports keep the flows apart whatever local ports are drawn.
        let mut new_tcp = peer.listen(&browser, 4434);
        let mut new = peer.open(&browser, 4434);
        let discard = |new: &mut Session| {
            for packet in &stale {
                assert_eq!(new.frame(5, packet), Ok(()));
                assert!(new.drain().is_none());
                assert_eq!(new.read(&mut [0; 7]), Ok(None));
            }
        };
        discard(&mut new);
        peer.settle(&mut new, &mut new_tcp);
        discard(&mut new);

        // The peer can also retransmit the old flow through the new tunnel.
        old_tcp.poll(60_000).unwrap();
        for packet in peer.output(&mut old_tcp) {
            new.frame(5, &packet).unwrap();
            new.tick().unwrap();
        }
        assert_eq!(peer.input(&mut new, &mut old_tcp), Err("reset"));

        assert_eq!(new.write(b"new request"), Ok(11));
        new.finish_writing();
        peer.settle(&mut new, &mut new_tcp);
        operations.push(drain(|buf| new_tcp.read(buf)));
        assert_eq!(
            operations,
            [
                (b"old request".to_vec(), true),
                (b"new request".to_vec(), true)
            ]
        );
        assert_eq!(new_tcp.write(b"new reply"), Ok(9));
        new_tcp.finish();
        peer.settle(&mut new, &mut new_tcp);
        assert_eq!(drain(|buf| new.read(buf)), (b"new reply".to_vec(), true));
        assert!(new.finish_writing());
    }

    #[test]
    fn reopen_never_repeats_the_previous_receive_index() {
        let browser = Identity::generate();
        let peer = Peer::new(&browser);
        let prefix = || {
            let mut session = peer.open(&browser, 4433);
            session.tick().unwrap();
            // The handshake initiation carries the receive index after its type.
            let frame = session.drain().unwrap();
            u32::from_le_bytes(frame[41..45].try_into().unwrap()) >> 8
        };
        let first = prefix();
        for n in 1..4 {
            assert_eq!(prefix(), (first + n) & 0xff_ffff);
        }
    }

    #[test]
    fn tunnel_input_is_bounded_before_decapsulation() {
        let browser = Identity::generate();
        let mut peer = Peer::new(&browser);
        let mut tcp = peer.listen(&browser, 4433);
        let mut session = peer.open(&browser, 4433);
        peer.settle(&mut session, &mut tcp);
        tcp.write(b"reply").unwrap();
        tcp.poll(0).unwrap();
        let mut ip = tcp.output().unwrap();
        // Pad outside the IPv6 payload, leaving room for the WireGuard header and tag.
        ip.resize(2048 - 32, 0);
        let mut buf = [0; 2048];
        let TunnResult::WriteToNetwork(packet) = peer.tunnel.encapsulate(&ip, &mut buf) else {
            panic!("peer encrypt");
        };
        assert_eq!(packet.len(), 2048);
        let mut frame = peer.relayed(packet);
        assert_eq!(session.frame(5, &frame), Ok(()));
        // Even the ciphertext alone would exceed the destination after the 16-byte header.
        frame.resize(32 + 16 + 2049, 0);
        assert_eq!(session.frame(5, &frame), Err("capacity"));
        frame.truncate(32 + 2049);
        assert_eq!(session.frame(5, &frame), Err("capacity"));
    }

    #[test]
    fn invalid_packets_remain_terminal() {
        let browser = Identity::generate();
        let mut peer = Peer::new(&browser);
        let mut tcp = peer.listen(&browser, 4433);
        let mut session = peer.open(&browser, 4433);
        peer.settle(&mut session, &mut tcp);
        assert_eq!(session.frame(5, &peer.relayed(b"malformed")), Err("tunnel"));
        assert_eq!(tcp.write(b"reply"), Ok(5));
        tcp.poll(0).unwrap();
        let mut packet = peer.output(&mut tcp).remove(0);
        *packet.last_mut().unwrap() ^= 1;
        assert_eq!(session.frame(5, &packet), Err("tunnel"));
        *packet.last_mut().unwrap() ^= 1;
        assert_eq!(session.frame(5, &packet), Ok(()));
        // The first packet is still waiting for a tick.
        assert_eq!(tcp.write(b"more"), Ok(4));
        tcp.poll(0).unwrap();
        let packet = peer.output(&mut tcp).remove(0);
        assert_eq!(session.frame(5, &packet), Err("capacity"));
    }
}
