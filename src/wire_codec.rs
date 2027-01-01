// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// Adapted from spullara/tailcat-rs b24e19b; see THIRD_PARTY_NOTICES.md.
use anyhow::{Result, anyhow, bail};
use crypto_box::{
    PublicKey, SalsaBox, SecretKey,
    aead::{Aead, AeadCore},
};
use rand::rngs::OsRng;

pub type Packet = ([u8; 32], Vec<u8>);
pub(crate) const MAX_PACKET: usize = 64 << 10;
const MAX_FRAME: usize = (1 << 20) + 64;
pub(crate) const DERP_MAGIC: &[u8] = b"DERP\xf0\x9f\x94\x91";

pub(super) fn check_frame_length(length: usize) -> Result<()> {
    if length > MAX_FRAME {
        bail!("DERP frame too large: {length}");
    }
    Ok(())
}

pub(super) fn encode_frame_header(kind: u8, body: &[u8]) -> Result<[u8; 5]> {
    if body.len() > MAX_FRAME {
        bail!("DERP frame too large: {}", body.len());
    }
    let mut header = [kind, 0, 0, 0, 0];
    header[1..].copy_from_slice(&(body.len() as u32).to_be_bytes());
    Ok(header)
}

/// NaCl's Curve25519/XSalsa20/Poly1305 box, including the 24-byte nonce.
pub fn seal_box(private: &[u8; 32], public: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>> {
    if *private == [0; 32] || *public == [0; 32] {
        bail!("cannot seal with zero key");
    }
    let cipher = SalsaBox::new(&PublicKey::from(*public), &SecretKey::from(*private));
    let nonce = SalsaBox::generate_nonce(&mut OsRng);
    let mut out = nonce.to_vec();
    out.extend(
        cipher
            .encrypt(&nonce, payload)
            .map_err(|_| anyhow!("NaCl box encryption failed"))?,
    );
    Ok(out)
}

pub fn open_box(private: &[u8; 32], public: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>> {
    if *private == [0; 32] || *public == [0; 32] || payload.len() < 40 {
        bail!("invalid NaCl box");
    }
    let cipher = SalsaBox::new(&PublicKey::from(*public), &SecretKey::from(*private));
    cipher
        .decrypt(payload[..24].into(), &payload[24..])
        .map_err(|_| anyhow!("NaCl box authentication failed"))
}
