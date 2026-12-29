// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// Adapted from src/{wire,derp,protocol,runtime}.rs; see ../THIRD_PARTY_NOTICES.md.
use crate::{Check, tcp::Connection};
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
use std::collections::VecDeque;
use wasm_bindgen::prelude::*;
use web_time::Instant;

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
    pub fn start(&self, offer: &[u8], port: u16) -> Check<Session> {
        if offer.len() != 64 || port == 0 {
            return Err("offer");
        }
        let peer: [u8; 32] = offer[..32].try_into().unwrap();
        let psk: [u8; 32] = offer[32..].try_into().unwrap();
        if peer == [0; 32] || psk == [0; 32] {
            return Err("offer");
        }
        let key = self.0.to_bytes();
        let mut mac = Hmac::<Sha256>::new_from_slice(&key).map_err(|_| "identity")?;
        mac.update(b"github.com/tailscale/tailcat disco key v1");
        let disco = StaticSecret::from(<[u8; 32]>::from(mac.finalize().into_bytes()));
        Ok(Session {
            key: SecretKey::from(key),
            node: PublicKey::from(&self.0).to_bytes(),
            disco: PublicKey::from(&disco).to_bytes(),
            peer,
            port,
            tunnel: Tunn::new(
                self.0.clone(),
                peer.into(),
                Some(psk),
                Some(25),
                rand::random::<u32>() >> 8,
                None,
            ),
            phase: Phase::Greeting,
            output: VecDeque::new(),
            start: Instant::now(),
            tcp: None,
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
    port: u16,
    tunnel: Tunn,
    phase: Phase,
    output: VecDeque<Vec<u8>>,
    start: Instant,
    tcp: Option<Connection>,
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
        let mut body = self.peer.to_vec();
        body.extend_from_slice(packet);
        self.enqueue(4, &body)
    }
    fn network(&mut self, packet: &[u8]) -> Check<()> {
        if !packet.starts_with(&self.peer) {
            return Ok(());
        }
        let packet = &packet[32..];
        if matches!(self.phase, Phase::Register) {
            if packet == b"meow\x02" {
                self.tcp = Some(Connection::new(&self.node, &self.peer, self.port)?);
                self.phase = Phase::Connected;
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
        for _ in 0..16 {
            match self.tunnel.decapsulate(None, input, &mut buf) {
                TunnResult::WriteToNetwork(frame) => self.send(frame)?,
                TunnResult::WriteToTunnelV6(ip, _) => {
                    return self.tcp.as_mut().ok_or("state")?.input(ip);
                }
                TunnResult::Done => return Ok(()),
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
                let mut ping = b"meow\x01".to_vec();
                ping.extend_from_slice(&self.node);
                ping.extend_from_slice(&self.disco);
                self.send(&ping)?;
                self.phase = Phase::Register;
            }
            (Phase::Register | Phase::Connected, 5) if body.len() >= 32 => self.network(body)?,
            (_, 0x12) if body.len() == 8 => self.enqueue(0x13, body)?,
            (_, 6) | (Phase::Connected | Phase::Register, 8 | 0x14) => (),
            _ => return Err("derp"),
        }
        Ok(())
    }
    pub fn tick(&mut self) -> Check<()> {
        let Some(tcp) = &mut self.tcp else {
            return Ok(());
        };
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
    pub fn stage(&self) -> String {
        match self.phase {
            Phase::Greeting => "greeting",
            Phase::Auth(_) => "auth",
            Phase::Register => "register",
            Phase::Connected => "tcp",
        }
        .into()
    }
    pub fn write(&mut self, data: &[u8]) -> Check<usize> {
        self.tcp.as_mut().map_or(Ok(0), |tcp| tcp.write(data))
    }
    pub fn finish_writing(&mut self) -> Check<()> {
        self.tcp.as_mut().ok_or("not-writable")?.finish()
    }
    pub fn read(&mut self, buf: &mut [u8]) -> Check<Option<usize>> {
        self.tcp.as_mut().map_or(Ok(None), |tcp| tcp.read(buf))
    }
}
