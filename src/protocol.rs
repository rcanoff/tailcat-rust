// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// Adapted from spullara/tailcat-rs b24e19b; see THIRD_PARTY_NOTICES.md.
//! Tailcat's stable wire vocabulary: keys, compact addresses, meow and disco.
//!
//! These encodings are intentionally independent of the networking backend.
use crate::Error;
use crate::wire::{open_box, seal_box};
use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::Value;
use hmac::{Hmac, Mac};
use rand::{RngCore, rngs::OsRng, seq::SliceRandom};
use serde::{Deserialize, Deserializer, Serialize, Serializer, ser::SerializeSeq};
use sha2::Sha256;
use std::{
    collections::BTreeMap,
    fmt, io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const DEFAULT_DERP_MAP_URL: &str = "https://tailcat.dev/derpmap.json";
pub const DISCO_MAGIC: &[u8] = b"TS\xf0\x9f\x92\xac";
const MAX_ADDRESS_BYTES: usize = 64 << 10;

/// A Curve25519 node identity. Debug output deliberately excludes secret bytes.
#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop)]
pub struct Identity(pub(crate) [u8; 32]);

impl Identity {
    /// Generate a fresh identity using the operating system's random source.
    pub fn generate() -> Self {
        let mut key = Self([0; 32]);
        OsRng.fill_bytes(&mut key.0);
        clamp(&mut key.0);
        key
    }

    /// Restore the exact secret previously returned by `export_secret`.
    pub fn from_secret(secret: [u8; 32]) -> crate::Result<Self> {
        if secret == [0; 32] {
            return Err(Error::InvalidKey);
        }
        Ok(Self(secret))
    }

    /// Keep these bytes in secure storage. They identify this endpoint.
    pub fn export_secret(&self) -> [u8; 32] {
        self.0
    }

    /// Public node key for registration and admission checks.
    pub fn public_key(&self) -> PeerKey {
        PeerKey(self.public())
    }

    pub(crate) fn public(&self) -> [u8; 32] {
        x25519_dalek::x25519(self.0, x25519_dalek::X25519_BASEPOINT_BYTES)
    }

    fn disco_private(&self) -> Zeroizing<[u8; 32]> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.0).expect("HMAC accepts any key");
        mac.update(b"github.com/tailscale/tailcat disco key v1");
        let mut raw = Zeroizing::<[u8; 32]>::new(mac.finalize().into_bytes().into());
        clamp(&mut raw);
        raw
    }

    /// Public discovery key derived from this identity, distinct from its node key.
    pub fn discovery_key(&self) -> [u8; 32] {
        x25519_dalek::x25519(*self.disco_private(), x25519_dalek::X25519_BASEPOINT_BYTES)
    }
}

impl Default for Identity {
    fn default() -> Self {
        Self::generate()
    }
}
impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identity([REDACTED])")
    }
}

/// An owned pre-shared key. Each clone wipes its bytes on drop.
/// The caller remains responsible for any copies of the input bytes.
#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop)]
pub struct PresharedKey(pub(crate) [u8; 32]);

impl From<[u8; 32]> for PresharedKey {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for PresharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PresharedKey([REDACTED])")
    }
}

/// A persistent, public node identity, distinct from a discovery key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerKey(pub(crate) [u8; 32]);

impl PeerKey {
    /// Import a nonzero node key. Verify its origin independently before admitting it.
    pub fn from_bytes(bytes: [u8; 32]) -> crate::Result<Self> {
        if bytes == [0; 32] {
            return Err(Error::InvalidKey);
        }
        Ok(Self(bytes))
    }

    /// Raw public node key bytes, suitable for out-of-band pairing.
    pub fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl fmt::Debug for PeerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PeerKey([REDACTED])")
    }
}

fn clamp(raw: &mut [u8; 32]) {
    raw[0] &= 248;
    raw[31] &= 127;
    raw[31] |= 64;
}

pub fn parse_hex_key(s: &str, prefix: &str) -> Result<[u8; 32]> {
    let hex = s
        .strip_prefix(prefix)
        .ok_or_else(|| anyhow!("key must start with {prefix}"))?;
    let mut raw = Zeroizing::new([0; 32]);
    hex::decode_to_slice(hex, &mut *raw)
        .context("key must contain exactly 32 hex-encoded bytes")?;
    Ok(*raw)
}

fn serialize_node_key<S: Serializer>(key: &[u8; 32], s: S) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_str(&format!("nodekey:{}", hex::encode(key)))
}
fn deserialize_node_key<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<[u8; 32], D::Error> {
    parse_hex_key(&String::deserialize(d)?, "nodekey:").map_err(serde::de::Error::custom)
}
fn serialize_disco_key<S: Serializer>(
    key: &Option<[u8; 32]>,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    match key {
        Some(k) => s.serialize_str(&format!("discokey:{}", hex::encode(k))),
        None => s.serialize_none(),
    }
}
fn deserialize_disco_key<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<[u8; 32]>, D::Error> {
    Option::<String>::deserialize(d)?
        .map(|s| parse_hex_key(&s, "discokey:").map_err(serde::de::Error::custom))
        .transpose()
}
fn serialize_psk<S: Serializer>(
    key: &Option<PresharedKey>,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    match key {
        Some(key) => {
            let mut text = Zeroizing::new([0; 68]);
            text[..4].copy_from_slice(b"psk:");
            hex::encode_to_slice(&key.0[..], &mut text[4..]).expect("64 hex digits");
            s.serialize_str(str::from_utf8(&text[..]).expect("ASCII key"))
        }
        None => s.serialize_none(),
    }
}
fn deserialize_psk<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<PresharedKey>, D::Error> {
    Option::<String>::deserialize(d)?
        .map(|s| {
            parse_hex_key(&Zeroizing::new(s), "psk:")
                .map(PresharedKey::from)
                .map_err(serde::de::Error::custom)
        })
        .transpose()
        .map(|key| key.filter(|k| k.0 != [0; 32]))
}
fn is_zero(v: &i64) -> bool {
    *v == 0
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ConnInfo {
    #[serde(
        serialize_with = "serialize_node_key",
        deserialize_with = "deserialize_node_key"
    )]
    pub server_public: [u8; 32],
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_disco_key",
        deserialize_with = "deserialize_disco_key"
    )]
    pub server_disco_public: Option<[u8; 32]>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_psk",
        deserialize_with = "deserialize_psk"
    )]
    pub preshared_key: Option<PresharedKey>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub region: Vec<Region>,
    #[serde(rename = "RegionID", skip_serializing_if = "is_zero")]
    pub region_id: i64,
}

impl fmt::Debug for ConnInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConnInfo([REDACTED])")
    }
}

/// A validated classic invitation. Parsing never performs network I/O.
#[derive(Clone, PartialEq, Eq)]
pub struct Address(pub(crate) ConnInfo);

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Address([REDACTED])")
    }
}

impl Address {
    /// Parse a classic invitation offline, requiring a pre-shared key.
    /// Structural validation does not establish trust in embedded relay destinations.
    pub fn parse(addr: &str) -> crate::Result<Self> {
        let address = Self::parse_allowing_no_psk(addr)?;
        if !address.has_psk() {
            return Err(Error::PskRequired);
        }
        Ok(address)
    }

    /// Explicit opt-in for classic peers configured without a pre-shared key.
    pub fn parse_allowing_no_psk(addr: &str) -> crate::Result<Self> {
        let info =
            parse_addr(addr).map_err(|e| e.downcast::<Error>().unwrap_or(Error::InvalidAddress))?;
        let disco = info.server_disco_public.ok_or(Error::InvalidKey)?;
        if info.server_public == [0; 32]
            || disco == [0; 32]
            || disco == info.server_public
            || info.preshared_key.as_ref().is_some_and(|k| k.0 == [0; 32])
        {
            return Err(Error::InvalidKey);
        }
        match info.region.as_slice() {
            [] if info.region_id > 0 => (),
            [region] if info.region_id == 0 => {
                region.validate()?;
                // A definite-length node array can be larger than its streaming input.
                info.validate_encoding()
                    .map_err(|_| Error::InvalidAddress)?;
            }
            _ => return Err(Error::InvalidRegion),
        }
        Ok(Self(info))
    }

    /// Includes the pre-shared key. Never log the returned string.
    pub fn encode(&self) -> String {
        self.0.addr().expect("validated invitation fits the limit")
    }
    /// Public identity of the invited server.
    pub fn peer_key(&self) -> PeerKey {
        PeerKey(self.0.server_public)
    }
    /// Public key used for discovery with the server, not its admission identity.
    pub fn discovery_key(&self) -> [u8; 32] {
        self.0.server_disco_public.expect("validated discovery key")
    }
    /// Whether a pre-shared key was supplied in the invitation.
    pub fn has_psk(&self) -> bool {
        self.0.preshared_key.is_some()
    }
    /// Region to look up in the relay map, or None for an embedded region.
    pub fn region_id(&self) -> Option<i64> {
        (self.0.region_id > 0).then_some(self.0.region_id)
    }
    /// Destinations to verify before approving the invitation, or None for a map region.
    pub fn embedded_region(&self) -> Option<&Region> {
        self.0.region.first()
    }
}

/// A group of relay and STUN nodes. Only trusted sources should supply network destinations.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Region {
    /// Positive map identifier, or zero for an unnumbered embedded region.
    #[serde(rename = "RegionID")]
    pub region_id: i64,
    /// Short region label from the map, for display only.
    pub region_code: String,
    /// Human-readable region name from the map.
    pub region_name: String,
    /// Candidate nodes. At least one must support relay traffic.
    #[serde(deserialize_with = "region_nodes")]
    pub nodes: Vec<Node>,
}

// Go emits null for a nil node slice. An unrelated empty region must not
// prevent selecting a usable one; validate the selected region before dialing.
fn region_nodes<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<Node>, D::Error> {
    Ok(Option::<Vec<Node>>::deserialize(d)?.unwrap_or_default())
}

/// Network targets and certificate policy for a relay-map entry.
/// Check all overrides against trusted configuration, not just the hostname.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Node {
    /// Node label from the map.
    pub name: String,
    /// Owning region's map identifier.
    #[serde(rename = "RegionID")]
    pub region_id: i64,
    /// Host for relay requests and, by default, DNS and TLS verification.
    pub host_name: String,
    /// Override TLS name or a sha256-raw: certificate pin. Empty uses the hostname.
    pub cert_name: String,
    /// IPv4 override. Empty allows DNS; the string "none" disables this family.
    #[serde(rename = "IPv4")]
    pub ipv4: String,
    /// IPv6 override. Empty allows DNS; the string "none" disables this family.
    #[serde(rename = "IPv6")]
    pub ipv6: String,
    /// STUN port. Zero uses 3478; -1 disables STUN on this node.
    #[serde(rename = "STUNPort")]
    pub stun_port: i32,
    /// TLS relay port. Zero uses 443.
    #[serde(rename = "DERPPort")]
    pub derp_port: i32,
    /// Wire-format compatibility field. Insecure nodes are rejected by validation.
    pub insecure_for_tests: bool,
    /// Use for STUN only, never for relay connections.
    #[serde(rename = "STUNOnly")]
    pub stun_only: bool,
}

impl Node {
    pub(crate) fn stun_target(&self, v6: bool) -> Option<(&str, u16)> {
        let address = if v6 { &self.ipv6 } else { &self.ipv4 };
        if self.stun_port < 0 || address == "none" {
            return None;
        }
        let host = if address.is_empty() {
            &self.host_name
        } else {
            address
        };
        Some((
            host,
            if self.stun_port == 0 {
                3478
            } else {
                self.stun_port as u16
            },
        ))
    }
}

impl Region {
    pub(crate) fn validate(&self) -> crate::Result<()> {
        use rustls::pki_types::ServerName;
        if self.region_id < 0 || !self.nodes.iter().any(|n| !n.stun_only) {
            return Err(Error::InvalidRegion);
        }
        for node in &self.nodes {
            let valid_certificate = match node.cert_name.strip_prefix("sha256-raw:") {
                Some(hash) => hex::decode_to_slice(hash, &mut [0; 32]).is_ok(),
                None => {
                    node.cert_name.is_empty()
                        || ServerName::try_from(node.cert_name.as_str()).is_ok()
                }
            };
            if node.insecure_for_tests
                || !valid_certificate
                || ServerName::try_from(node.host_name.as_str()).is_err()
                || !(0..=65535).contains(&node.derp_port)
                || !(-1..=65535).contains(&node.stun_port)
                || (!matches!(node.ipv4.as_str(), "" | "none")
                    && node.ipv4.parse::<std::net::Ipv4Addr>().is_err())
                || (!matches!(node.ipv6.as_str(), "" | "none")
                    && node.ipv6.parse::<Ipv6Addr>().is_err())
                || (node.ipv4 == "none" && node.ipv6 == "none")
            {
                return Err(Error::InvalidRegion);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct DerpMap {
    pub regions: BTreeMap<i64, Region>,
}

impl ConnInfo {
    pub fn addr(&self) -> Result<String> {
        encode_addr(self)
    }
    pub(crate) fn validate_encoding(&self) -> Result<()> {
        write_addr(self, None).map(|_| ())
    }
    #[cfg(test)]
    pub fn for_key(key: &Identity) -> Self {
        Self {
            server_public: key.public(),
            server_disco_public: Some(key.discovery_key()),
            ..Self::default()
        }
    }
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

#[cfg(test)]
fn field(name: &str, value: Value) -> (Value, Value) {
    (Value::Text(name.into()), value)
}

struct KeyBytes<'a>(&'a [u8; 32]);

impl Serialize for KeyBytes<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_bytes(self.0)
    }
}

// Borrow the compact wire fields so validation doesn't build another
// region tree or copy the PSK into a CBOR Value.
#[derive(Serialize)]
struct CompactAddress<'a> {
    p: KeyBytes<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    k: Option<KeyBytes<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    q: Option<KeyBytes<'a>>,
    #[serde(
        skip_serializing_if = "<[Region]>::is_empty",
        serialize_with = "compact_regions"
    )]
    r: &'a [Region],
    #[serde(skip_serializing_if = "is_zero")]
    i: i64,
}

fn compact_regions<S: Serializer>(
    regions: &[Region],
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct CompactRegion<'a> {
        #[serde(rename = "N", skip_serializing_if = "Option::is_none")]
        nodes: Option<CompactNodes<'a>>,
    }

    s.collect_seq(regions.iter().map(|r| {
        let count = r.nodes.iter().filter(|n| !n.stun_only).count();
        CompactRegion {
            nodes: (count != 0).then_some(CompactNodes(&r.nodes, count)),
        }
    }))
}

struct CompactNodes<'a>(&'a [Node], usize);

impl Serialize for CompactNodes<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct CompactNode<'a> {
            #[serde(skip_serializing_if = "str::is_empty")]
            n: &'a str,
            #[serde(skip_serializing_if = "str::is_empty")]
            h: &'a str,
            #[serde(skip_serializing_if = "str::is_empty")]
            t: &'a str,
            #[serde(rename = "4", skip_serializing_if = "str::is_empty")]
            ipv4: &'a str,
            #[serde(rename = "6", skip_serializing_if = "str::is_empty")]
            ipv6: &'a str,
            #[serde(skip_serializing_if = "is_zero")]
            s: i64,
            #[serde(skip_serializing_if = "is_zero")]
            d: i64,
            #[serde(skip_serializing_if = "Option::is_none")]
            x: Option<bool>,
        }

        let mut nodes = s.serialize_seq(Some(self.1))?;
        for node in self.0.iter().filter(|n| !n.stun_only) {
            nodes.serialize_element(&CompactNode {
                n: if node.host_name.is_empty() {
                    &node.name
                } else {
                    ""
                },
                h: &node.host_name,
                t: &node.cert_name,
                ipv4: &node.ipv4,
                ipv6: &node.ipv6,
                s: i64::from(node.stun_port),
                d: i64::from(node.derp_port),
                x: node.insecure_for_tests.then_some(true),
            })?;
        }
        nodes.end()
    }
}

struct AddressWriter<'a> {
    remaining: usize,
    output: Option<&'a mut Vec<u8>>,
}

impl io::Write for AddressWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.remaining = self
            .remaining
            .checked_sub(buf.len())
            .ok_or_else(|| io::Error::other("tailcat address is too large"))?;
        if let Some(output) = &mut self.output {
            output.extend_from_slice(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn write_addr(ci: &ConnInfo, output: Option<&mut Vec<u8>>) -> Result<usize> {
    fn nonzero(key: &[u8; 32]) -> Option<KeyBytes<'_>> {
        (*key != [0; 32]).then_some(KeyBytes(key))
    }

    let address = CompactAddress {
        p: KeyBytes(&ci.server_public),
        k: ci.server_disco_public.as_ref().and_then(nonzero),
        q: ci.preshared_key.as_ref().and_then(|key| nonzero(&key.0)),
        r: &ci.region,
        i: ci.region_id,
    };
    let mut writer = AddressWriter {
        remaining: MAX_ADDRESS_BYTES,
        output,
    };
    ciborium::ser::into_writer(&address, &mut writer)?;
    Ok(MAX_ADDRESS_BYTES - writer.remaining)
}

pub fn encode_addr(ci: &ConnInfo) -> Result<String> {
    // Allocate once: growing the buffer could free unwiped key bytes.
    let size = write_addr(ci, None)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(size));
    write_addr(ci, Some(&mut bytes))?;
    let mut addr = String::with_capacity(2 + (bytes.len() * 4).div_ceil(3));
    addr.push_str("tc");
    URL_SAFE_NO_PAD.encode_string(&*bytes, &mut addr);
    Ok(addr)
}

struct DecodedAddress(Value);

impl Drop for DecodedAddress {
    fn drop(&mut self) {
        if let Value::Map(fields) = &mut self.0 {
            for (name, value) in fields {
                if name.as_text() == Some("q")
                    && let Value::Bytes(bytes) = value
                {
                    bytes.zeroize();
                }
            }
        }
    }
}

fn decode_addr(addr: &str) -> Result<DecodedAddress> {
    let rest = addr
        .strip_prefix("tc")
        .ok_or_else(|| anyhow!("tailcat address doesn't start with \"tc\""))?;
    if rest.len() > (MAX_ADDRESS_BYTES * 4).div_ceil(3) {
        bail!("tailcat address is too large");
    }
    let mut bytes = Zeroizing::new(Vec::new());
    URL_SAFE_NO_PAD
        .decode_vec(rest, &mut bytes)
        .context("base64 decode")?;
    let mut reader = bytes.as_slice();
    let value = DecodedAddress(
        ciborium::de::from_reader_with_recursion_limit(&mut reader, 12)
            .context("CBOR unmarshal")?,
    );
    if !reader.is_empty() {
        bail!("trailing data after CBOR address");
    }
    Ok(value)
}

fn as_map<'a>(value: &'a Value, allowed: &str) -> Result<&'a [(Value, Value)]> {
    let fields = value.as_map().context("expected CBOR map")?;
    let mut seen = 0u32;
    for (key, value) in fields {
        let key = key
            .as_text()
            .filter(|k| k.len() == 1)
            .context("invalid field")?;
        let bit = 1u32 << allowed.find(key).context("unknown field")?;
        if seen & bit != 0 || matches!(value, Value::Null) {
            bail!("duplicate or null field");
        }
        seen |= bit;
    }
    Ok(fields)
}
fn lookup<'a>(fields: &'a [(Value, Value)], name: &str) -> Option<&'a Value> {
    fields.iter().rev().find_map(|(k, v)| {
        if k.as_text() == Some(name) {
            Some(v)
        } else {
            None
        }
    })
}
fn read_int(fields: &[(Value, Value)], name: &str) -> Result<i64> {
    match lookup(fields, name) {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Integer(i)) => i64::try_from(*i).context("integer out of range"),
        _ => bail!("{name} must be an integer"),
    }
}
fn read_string(fields: &[(Value, Value)], name: &str) -> Result<String> {
    match lookup(fields, name) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::Text(s)) => Ok(s.clone()),
        _ => bail!("{name} must be text"),
    }
}
fn read_bool(fields: &[(Value, Value)], name: &str) -> Result<bool> {
    match lookup(fields, name) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        _ => bail!("{name} must be a boolean"),
    }
}
fn read_array<'a>(fields: &'a [(Value, Value)], name: &str) -> Result<&'a [Value]> {
    match lookup(fields, name) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(a)) => Ok(a),
        _ => bail!("{name} must be an array"),
    }
}
fn read_key(fields: &[(Value, Value)], name: &str) -> Result<Option<[u8; 32]>> {
    match lookup(fields, name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bytes(b)) => {
            Ok(Some(b.as_slice().try_into().map_err(|_| {
                anyhow!("invalid public key length {}, want 32", b.len())
            })?))
        }
        _ => bail!("{name} must be a 32-byte CBOR byte string"),
    }
}

pub fn parse_addr(addr: &str) -> Result<ConnInfo> {
    let value = decode_addr(addr)?;
    let fields = as_map(&value.0, "pkqyri")?;
    // Test the Go mode bit before reading q: hybrid PSKs are only 16 bytes.
    if read_bool(fields, "y")? {
        return Err(Error::UnsupportedHybrid.into());
    }
    let mut ci = ConnInfo {
        server_public: read_key(fields, "p")?.unwrap_or_default(),
        server_disco_public: read_key(fields, "k")?,
        preshared_key: read_key(fields, "q")?.map(PresharedKey::from),
        region_id: read_int(fields, "i")?,
        region: Vec::new(),
    };
    for (ri, value) in read_array(fields, "r")?.iter().enumerate() {
        if matches!(value, Value::Null) {
            bail!("invalid tailcat address: region {ri} is null");
        }
        let fields = as_map(value, "icmN")?;
        let id = read_int(fields, "i")?;
        let mut r = Region {
            region_id: if id == 0 { ri as i64 + 1 } else { id },
            region_code: read_string(fields, "c")?,
            region_name: read_string(fields, "m")?,
            nodes: Vec::new(),
        };
        if r.region_code.is_empty() {
            r.region_code = r.region_id.to_string();
        }
        for (ni, value) in read_array(fields, "N")?.iter().enumerate() {
            if matches!(value, Value::Null) {
                bail!("invalid tailcat address: region {ri} node {ni} is null");
            }
            let fields = as_map(value, "niht46sdx")?;
            let mut n = Node {
                name: read_string(fields, "n")?,
                region_id: read_int(fields, "i")?,
                host_name: read_string(fields, "h")?,
                cert_name: read_string(fields, "t")?,
                ipv4: read_string(fields, "4")?,
                ipv6: read_string(fields, "6")?,
                stun_port: read_int(fields, "s")?
                    .try_into()
                    .context("invalid STUN port")?,
                derp_port: read_int(fields, "d")?
                    .try_into()
                    .context("invalid DERP port")?,
                insecure_for_tests: read_bool(fields, "x")?,
                stun_only: false,
            };
            if n.region_id == 0 {
                n.region_id = r.region_id;
            }
            if n.name.is_empty() {
                n.name.clone_from(&n.host_name);
            }
            r.nodes.push(n);
        }
        ci.region.push(r);
    }
    Ok(ci)
}

#[cfg(test)]
/// A diagnostic decode preserving null entries and implicit-field omissions.
pub fn parse_addr_raw(addr: &str) -> Result<serde_json::Value> {
    fn convert(value: &Value, level: usize) -> Result<serde_json::Value> {
        if matches!(value, Value::Null) {
            return Ok(serde_json::Value::Null);
        }
        let fields = as_map(value, "pkqyricmNnht46sdx")?;
        let mut out = serde_json::Map::new();
        if level == 0 {
            out.insert(
                "ServerPublic".into(),
                format!(
                    "nodekey:{}",
                    hex::encode(read_key(fields, "p")?.unwrap_or_default())
                )
                .into(),
            );
            if let Some(k) = read_key(fields, "q")? {
                out.insert(
                    "PresharedKey".into(),
                    format!("psk:{}", hex::encode(k)).into(),
                );
            }
            if let Some(k) = read_key(fields, "k")? {
                out.insert(
                    "ServerDiscoPublic".into(),
                    format!("discokey:{}", hex::encode(k)).into(),
                );
            }
        }
        for (short, long) in [("i", "RegionID"), ("s", "STUNPort"), ("d", "DERPPort")] {
            let v = read_int(fields, short)?;
            if v != 0 {
                out.insert(long.into(), v.into());
            }
        }
        for (short, long) in [
            ("c", "RegionCode"),
            ("m", "RegionName"),
            ("n", "Name"),
            ("h", "HostName"),
            ("t", "CertName"),
            ("4", "IPv4"),
            ("6", "IPv6"),
        ] {
            let v = read_string(fields, short)?;
            if !v.is_empty() {
                out.insert(long.into(), v.into());
            }
        }
        if read_bool(fields, "x")? {
            out.insert("InsecureForTests".into(), true.into());
        }
        let (short, long) = if level == 0 {
            ("r", "Region")
        } else {
            ("N", "Nodes")
        };
        let a = read_array(fields, short)?;
        if !a.is_empty() {
            out.insert(
                long.into(),
                serde_json::Value::Array(
                    a.iter()
                        .map(|v| convert(v, level + 1))
                        .collect::<Result<_>>()?,
                ),
            );
        }
        Ok(out.into())
    }
    convert(&decode_addr(addr)?.0, 0)
}

pub fn tc_addr_for_key(key: &[u8; 32]) -> Ipv6Addr {
    let mut raw = [
        0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    raw[6..].copy_from_slice(&key[..10]);
    Ipv6Addr::from(raw)
}

pub fn encode_meow_ping(node: &[u8; 32], disco: &[u8; 32]) -> Vec<u8> {
    let mut b = b"meow\x01".to_vec();
    b.extend_from_slice(node);
    b.extend_from_slice(disco);
    b
}
pub fn encode_meowed() -> Vec<u8> {
    b"meow\x02".to_vec()
}
pub fn is_meow_packet(b: &[u8]) -> bool {
    b.starts_with(b"meow")
}
pub fn is_meowed_packet(b: &[u8]) -> bool {
    b.starts_with(b"meow\x02")
}
pub fn parse_meow_ping(b: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    if b.len() < 69 || !b.starts_with(b"meow\x01") {
        return None;
    }
    let disco: [u8; 32] = b[37..69].try_into().ok()?;
    if disco == [0; 32] || b[5..37] == [0; 32] || b[5..37] == disco {
        return None;
    }
    Some((b[5..37].try_into().ok()?, disco))
}

pub fn seal_disco(key: &Identity, peer_disco: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>> {
    let mut b = DISCO_MAGIC.to_vec();
    let private = key.disco_private();
    b.extend_from_slice(&x25519_dalek::x25519(
        *private,
        x25519_dalek::X25519_BASEPOINT_BYTES,
    ));
    b.extend(seal_box(&private, peer_disco, payload)?);
    Ok(b)
}

pub fn open_disco(key: &Identity, packet: &[u8]) -> Result<([u8; 32], Vec<u8>)> {
    if packet.len() < 78 || !packet.starts_with(DISCO_MAGIC) {
        bail!("invalid disco wrapper");
    }
    let public = packet[6..38].try_into()?;
    Ok((
        public,
        open_box(&key.disco_private(), &public, &packet[38..])?,
    ))
}

pub fn encode_call_me_maybe(endpoints: &[SocketAddr]) -> Vec<u8> {
    let mut b = vec![3, 0];
    for endpoint in endpoints {
        b.extend_from_slice(
            &match endpoint.ip() {
                IpAddr::V4(a) => a.to_ipv6_mapped(),
                IpAddr::V6(a) => a,
            }
            .octets(),
        );
        b.extend_from_slice(&endpoint.port().to_be_bytes());
    }
    b
}

pub fn parse_call_me_maybe(payload: &[u8]) -> impl Iterator<Item = SocketAddr> + '_ {
    let payload = if payload.starts_with(&[3, 0]) && (payload.len() - 2).is_multiple_of(18) {
        payload
    } else {
        &[3, 0]
    };
    payload[2..].as_chunks::<18>().0.iter().map(|p| {
        let a = Ipv6Addr::from(<[u8; 16]>::try_from(&p[..16]).expect("chunk size"));
        SocketAddr::new(
            a.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(a)),
            u16::from_be_bytes([p[16], p[17]]),
        )
    })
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

// Tailcat's STUN servers require SOFTWARE=tailnode and a final FINGERPRINT.
pub(crate) fn stun_request(txid: [u8; 12]) -> [u8; 40] {
    let mut request = [0; 40];
    request[..8].copy_from_slice(&[0, 1, 0, 20, 0x21, 0x12, 0xa4, 0x42]);
    request[8..20].copy_from_slice(&txid);
    request[20..24].copy_from_slice(&[0x80, 0x22, 0, 8]);
    request[24..32].copy_from_slice(b"tailnode");
    request[32..36].copy_from_slice(&[0x80, 0x28, 0, 4]);

    // RFC 5389 §15.5: IEEE CRC-32 covers the full length field but not FINGERPRINT itself.
    let mut crc = u32::MAX;
    for &byte in &request[..32] {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 == 0 { 0 } else { 0xedb8_8320 };
        }
    }
    request[36..].copy_from_slice(&(!crc ^ 0x5354_554e).to_be_bytes());
    request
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_stun_binding_request() {
        // tailscale.com/net/stun.Request with transaction ID 00..0b.
        let request = stun_request(std::array::from_fn(|i| i as u8));
        assert_eq!(
            hex::encode(request),
            "000100142112a442000102030405060708090a0b802200087461696c6e6f6465802800048aabad90"
        );
    }

    #[test]
    fn secret_owners_zeroize_on_drop_and_redact_debug() {
        fn require_wipe<T: zeroize::ZeroizeOnDrop>(_: &T) {}

        let identity = Identity::from_secret([42; 32]).unwrap();
        let psk = PresharedKey::from([42; 32]);
        require_wipe(&identity);
        require_wipe(&psk);
        assert!(format!("{identity:?}") == "Identity([REDACTED])");
        assert!(format!("{psk:?}") == "PresharedKey([REDACTED])");
    }

    #[test]
    fn preshared_key_roundtrips_and_rejects_bad_lengths() {
        let ci = ConnInfo {
            preshared_key: Some([42; 32].into()),
            ..ConnInfo::for_key(&Identity::generate())
        };
        assert_eq!(parse_addr(&ci.addr().unwrap()).unwrap(), ci);
        let json = serde_json::to_string(&ci).unwrap();
        assert!(json.contains("psk:2a2a"));
        assert_eq!(serde_json::from_str::<ConnInfo>(&json).unwrap(), ci);
        assert!(serde_json::from_str::<ConnInfo>(r#"{"PresharedKey":"psk:00"}"#).is_err());
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(
            &Value::Map(vec![field("q", Value::Bytes(vec![1; 31]))]),
            &mut bytes,
        )
        .unwrap();
        assert!(parse_addr(&format!("tc{}", URL_SAFE_NO_PAD.encode(bytes))).is_err());
    }

    #[test]
    fn go_address_vectors() {
        let mut key = [0; 32];
        key[1] = 1;
        key[2] = 2;
        key[31] = 31;
        for (region_id, addr) in [
            (0, "tcoWFwWCAAAQIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAHw"),
            (
                10,
                "tcomFwWCAAAQIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAH2FpCg",
            ),
        ] {
            let ci = ConnInfo {
                server_public: key,
                region_id,
                ..Default::default()
            };
            assert_eq!(encode_addr(&ci).unwrap(), addr);
            assert_eq!(parse_addr(addr).unwrap(), ci);
        }
    }

    #[test]
    fn embeds_only_required_fields() {
        let key = Identity([7; 32]);
        let mut ci = ConnInfo::for_key(&key);
        ci.region.push(Region {
            region_id: 123,
            region_code: "sea".into(),
            region_name: "Seattle".into(),
            nodes: vec![
                Node {
                    name: "10a".into(),
                    region_id: 123,
                    host_name: "relay.test".into(),
                    cert_name: "cert.test".into(),
                    ipv6: "none".into(),
                    stun_port: -1,
                    derp_port: 8443,
                    insecure_for_tests: true,
                    ..Default::default()
                },
                Node {
                    stun_only: true,
                    ..Default::default()
                },
            ],
        });
        let encoded = encode_addr(&ci).unwrap();
        let got = parse_addr(&encoded).unwrap();
        assert_eq!(got.region[0].region_id, 1);
        assert_eq!(got.region[0].region_code, "1");
        assert_eq!(got.region[0].nodes.len(), 1);
        assert_eq!(got.region[0].nodes[0].name, "relay.test");
        assert_eq!(got.region[0].nodes[0].cert_name, "cert.test");
        assert_eq!(encode_addr(&got).unwrap(), encoded);
    }

    fn raw_addr(v: Value) -> String {
        let mut raw = vec![];
        ciborium::ser::into_writer(&v, &mut raw).unwrap();
        format!("tc{}", URL_SAFE_NO_PAD.encode(raw))
    }

    #[test]
    fn malformed_addresses_are_errors() {
        for n in [0, 31, 33] {
            let addr = raw_addr(Value::Map(vec![field("p", Value::Bytes(vec![0; n]))]));
            assert!(parse_addr(&addr).is_err());
            assert!(parse_addr_raw(&addr).is_err());
        }
        for value in [
            Value::Null,
            Value::Map(vec![field("N", Value::Array(vec![Value::Null]))]),
        ] {
            let addr = raw_addr(Value::Map(vec![field("r", Value::Array(vec![value]))]));
            assert!(parse_addr(&addr).is_err());
            assert!(parse_addr_raw(&addr).is_ok());
        }
    }

    #[test]
    fn meow_fixed_offsets_and_trailers() {
        let ping = encode_meow_ping(&[1; 32], &[2; 32]);
        assert_eq!(ping.len(), 69);
        for n in 0..69 {
            assert!(parse_meow_ping(&ping[..n]).is_none());
        }
        assert_eq!(
            parse_meow_ping(&[ping, vec![3]].concat()),
            Some(([1; 32], [2; 32]))
        );
        assert!(parse_meow_ping(&encode_meow_ping(&[1; 32], &[0; 32])).is_none());
        assert!(is_meowed_packet(b"meow\x02extra"));
        assert!(!is_meow_packet(DISCO_MAGIC));
    }

    #[test]
    fn keys_and_disco_authenticate() {
        let a = Identity([7; 32]);
        let b = Identity([8; 32]);
        assert_ne!(a.public(), a.discovery_key());
        assert_eq!(a.discovery_key(), a.clone().discovery_key());
        assert_eq!(Identity::from_secret(a.export_secret()).unwrap(), a);
        let packet = seal_disco(&a, &b.discovery_key(), b"test").unwrap();
        assert_eq!(
            open_disco(&b, &packet).unwrap(),
            (a.discovery_key(), b"test".to_vec())
        );
        let mut corrupted = packet;
        *corrupted.last_mut().unwrap() ^= 1;
        assert!(open_disco(&b, &corrupted).is_err());
    }

    #[test]
    fn endpoint_roundtrips() {
        let endpoints = [
            "192.0.2.1:1234".parse().unwrap(),
            "[2001:db8::1]:2345".parse().unwrap(),
        ];
        assert_eq!(
            parse_call_me_maybe(&encode_call_me_maybe(&endpoints)).collect::<Vec<_>>(),
            endpoints
        );
        assert_eq!(tc_addr_for_key(&[0; 32]).to_string(), "fd7a:115c:a1e0::");
    }

    #[test]
    fn json_uses_go_key_and_field_names() {
        let ci = ConnInfo::for_key(&Identity([7; 32]));
        let json = serde_json::to_value(&ci).unwrap();
        assert!(
            json["ServerPublic"]
                .as_str()
                .unwrap()
                .starts_with("nodekey:")
        );
        assert!(
            json["ServerDiscoPublic"]
                .as_str()
                .unwrap()
                .starts_with("discokey:")
        );
        assert_eq!(serde_json::from_value::<ConnInfo>(json).unwrap(), ci);
        let dm: DerpMap = serde_json::from_str(r#"{"Regions":{"1":{"RegionID":1,"Nodes":[{"HostName":"localhost","IPv4":"127.0.0.1","DERPPort":443}]}}}"#).unwrap();
        assert_eq!(dm.regions[&1].nodes[0].ipv4, "127.0.0.1");
    }
}
