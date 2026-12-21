// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// Adapted from spullara/tailcat-rs b24e19b; see THIRD_PARTY_NOTICES.md.
//! Shared framing for the transport and loopback test relay.
use anyhow::{Context, Result, anyhow, bail};
use crypto_box::{
    PublicKey, SalsaBox, SecretKey,
    aead::{Aead, AeadCore},
};
use rand::rngs::OsRng;
use std::time::Duration;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    task::JoinHandle,
    time::timeout,
};
pub type Packet = ([u8; 32], Vec<u8>);
pub(crate) const MAX_PACKET: usize = 64 << 10;
const MAX_FRAME: usize = (1 << 20) + 64;
pub(crate) const DERP_MAGIC: &[u8] = b"DERP\xf0\x9f\x94\x91";

pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(u8, Vec<u8>)> {
    let kind = reader.read_u8().await?;
    let length = reader.read_u32().await? as usize;
    if length > MAX_FRAME {
        bail!("DERP frame too large: {length}");
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).await?;
    Ok((kind, body))
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: u8,
    body: &[u8],
) -> Result<()> {
    write_frame_until(writer, kind, body, std::future::pending()).await
}

pub(crate) async fn write_frame_until<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: u8,
    body: &[u8],
    cancelled: impl Future<Output = ()>,
) -> Result<()> {
    if body.len() > MAX_FRAME {
        bail!("DERP frame too large: {}", body.len());
    }
    let mut header = [kind, 0, 0, 0, 0];
    header[1..].copy_from_slice(&(body.len() as u32).to_be_bytes());
    timeout(Duration::from_secs(10), async {
        // write() is cancellation-safe. Only a *partially* committed frame
        // forces the relay session to be discarded on revocation.
        tokio::pin!(cancelled);
        let n = tokio::select! {
            biased;
            _=&mut cancelled=>return Ok(()),
            written=writer.write(&header)=>written?,
        };
        if n == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        tokio::select! {
            biased;
            _=&mut cancelled=>Err(std::io::ErrorKind::Interrupted.into()),
            result=async {
                writer.write_all(&header[n..]).await?;
                writer.write_all(body).await?;
                writer.flush().await
            }=>result,
        }
    })
    .await
    .context("DERP write timed out")??;
    Ok(())
}

pub(crate) struct ReaderTask(pub(crate) JoinHandle<()>);
impl Drop for ReaderTask {
    fn drop(&mut self) {
        self.0.abort();
    }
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
