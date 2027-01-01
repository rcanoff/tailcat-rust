// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// Adapted from spullara/tailcat-rs b24e19b; see THIRD_PARTY_NOTICES.md.
use crate::protocol::{ConnInfo, DEFAULT_DERP_MAP_URL, DerpMap, stun_request};
use anyhow::{Result, anyhow, bail};
use rand::{RngCore, rngs::OsRng, seq::SliceRandom};
use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

impl ConnInfo {
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn expand(
        &mut self,
        url: Option<&str>,
        is_server: bool,
        route: crate::discovery::Route,
    ) -> Result<()> {
        expand(self, url, is_server, route).await
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn fetch_derp_map(
    url: Option<&str>,
    is_server: bool,
    proxy: Option<std::net::SocketAddr>,
) -> Result<DerpMap> {
    let url = url.unwrap_or(DEFAULT_DERP_MAP_URL);
    let url = reqwest::Url::parse(url)?;
    if url.scheme() != "https"
        && !(url.scheme() == "http"
            && url
                .host_str()
                .and_then(|host| host.trim_matches(['[', ']']).parse::<IpAddr>().ok())
                .is_some_and(|ip| ip.is_loopback()))
    {
        bail!("relay maps require HTTPS outside loopback");
    }
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(proxy) = proxy {
        builder = builder.proxy(reqwest::Proxy::all(format!("http://{proxy}"))?);
    }
    let client = builder.build()?;
    let mut res = client
        .get(url)
        .header("Tailcat-Mode", if is_server { "server" } else { "client" })
        .send()
        .await?
        .error_for_status()?;
    let mut data = Vec::new();
    while let Some(chunk) = res.chunk().await? {
        if data.len() + chunk.len() > 8 << 20 {
            bail!("DERP map exceeds 8 MiB");
        }
        data.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&data)?)
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn expand(
    ci: &mut ConnInfo,
    url: Option<&str>,
    is_server: bool,
    route: crate::discovery::Route,
) -> Result<()> {
    for r in &mut ci.region {
        if r.region_id == 0 {
            r.region_id = 1;
        }
        for n in &mut r.nodes {
            if n.region_id == 0 {
                n.region_id = r.region_id;
            }
        }
    }
    if !ci.region.is_empty() || ci.region_id == 0 {
        return Ok(());
    }
    let mut dm = fetch_derp_map(url, is_server, route.proxy).await?;
    if ci.region_id == -1 {
        dm.regions
            .retain(|id, region| *id > 0 && region.validate().is_ok());
        if dm.regions.is_empty() {
            bail!("failed to auto-detect any regions");
        }
        for r in dm.regions.values_mut() {
            r.nodes.shuffle(&mut rand::thread_rng());
        }
        let best = if route.udp == crate::UdpMode::Disabled {
            None
        } else {
            pick_best_region(&dm).await
        };
        let id = best.unwrap_or_else(|| {
            **dm.regions
                .keys()
                .collect::<Vec<_>>()
                .choose(&mut rand::thread_rng())
                .expect("nonempty regions")
        });
        ci.region = vec![dm.regions.remove(&id).expect("known region")];
        ci.region_id = id;
    } else {
        ci.region
            .push(dm.regions.remove(&ci.region_id).ok_or_else(|| {
                anyhow!(
                    "no DERP region {} exists in {}",
                    ci.region_id,
                    url.unwrap_or(DEFAULT_DERP_MAP_URL)
                )
            })?);
    }
    Ok(())
}

/// Probe relay STUN servers concurrently; no privileged/raw sockets are required.
#[cfg(not(target_arch = "wasm32"))]
pub async fn pick_best_region(dm: &DerpMap) -> Option<i64> {
    if dm.regions.len() == 1 {
        return dm.regions.keys().next().copied();
    }
    let mut tasks = tokio::task::JoinSet::new();
    for (id, region) in &dm.regions {
        for node in region
            .nodes
            .iter()
            .filter(|n| n.stun_target(false).is_some())
            .take(2)
        {
            let id = *id;
            let node = node.clone();
            tasks.spawn(async move {
                tokio::time::timeout(Duration::from_secs(2), async {
                    let target = tokio::net::lookup_host(
                        node.stun_target(false).expect("filtered STUN target"),
                    )
                    .await?
                    .find(SocketAddr::is_ipv4)
                    .ok_or_else(|| anyhow!("no IPv4 STUN address"))?;
                    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
                    let mut txid = [0; 12];
                    OsRng.fill_bytes(&mut txid);
                    let request = stun_request(txid);
                    let now = Instant::now();
                    socket.send_to(&request, target).await?;
                    let mut response = [0u8; 2048];
                    let (len, source) = socket.recv_from(&mut response).await?;
                    if source != target
                        || len < 20
                        || response[..2] != [1, 1]
                        || response[4..20] != request[4..20]
                    {
                        bail!("invalid STUN response");
                    }
                    Ok::<_, anyhow::Error>((id, now.elapsed()))
                })
                .await
                .ok()
                .and_then(Result::ok)
            });
        }
    }
    let mut best = None;
    while let Some(result) = tasks.join_next().await {
        if let Ok(Some((id, latency))) = result
            && best.is_none_or(|(_, b)| latency < b)
        {
            best = Some((id, latency));
        }
    }
    best.map(|(id, _)| id)
}
