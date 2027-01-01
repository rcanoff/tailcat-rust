// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// Adapted from spullara/tailcat-rs b24e19b; see THIRD_PARTY_NOTICES.md.
//! Shared framing for the transport and loopback test relay.
#[path = "wire_codec.rs"]
mod codec;
use anyhow::{Context, Result};
pub(crate) use codec::*;
use std::time::Duration;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};

pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(u8, Vec<u8>)> {
    let kind = reader.read_u8().await?;
    let length = reader.read_u32().await? as usize;
    check_frame_length(length)?;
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
    let header = encode_frame_header(kind, body)?;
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
