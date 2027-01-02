use crate::{
    Check, Error,
    protocol::{self, ConnInfo, Node, PresharedKey, Region},
    session::Identity,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::ops::Range;
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

// Native decoding normalizes omissions and accepts indefinite CBOR. Check only
// representation constraints here, before allocating the native value tree.
// All containers in this subset are maps or singleton arrays of maps.
struct Fields {
    present: u8,
    secret: Option<Range<usize>>,
    blobs: [Option<(u8, usize)>; 12],
    region_id: bool,
}

fn compact_fields(mut bytes: &[u8]) -> Option<Fields> {
    let len = bytes.len();
    let mut found = Fields {
        present: 0,
        blobs: [None; 12],
        secret: None,
        region_id: false,
    };
    let mut fields = 0;
    let mut public_keys = [false; 2];
    while let Some((&head, rest)) = bytes.split_first() {
        bytes = rest;
        match head {
            0xa0..=0xa6 | 0x81 => continue,
            0x61 => (),
            _ => return None,
        }
        fields += 1;
        if fields > 12 {
            return None;
        }
        let (&name, rest) = bytes.split_first()?;
        bytes = rest;
        match name {
            // Each public key is copied out before redaction, so it needs one source.
            b'p' | b'k' => {
                let seen = &mut public_keys[usize::from(name == b'k')];
                if *seen {
                    return None;
                }
                *seen = true;
            }
            b'q' | b'y' | b'r' | b'N' => (),
            b'i' => found.region_id = true,
            _ => found.present |= 1 << b"ht46sd".iter().position(|&n| n == name)?,
        }
        let (&value, rest) = bytes.split_first()?;
        bytes = rest;
        match value {
            0x81 | 0xf4 | 0xf5 | 0x20 | 0..=23 => (),
            0x18 if *bytes.first()? >= 24 => bytes = &bytes[1..],
            0x19 if *bytes.first()? != 0 => bytes = bytes.get(2..)?,
            // Hybrid PSKs are 16 bytes; the shared parser refuses them elsewhere.
            0x50 if name == b'q' => bytes = take_secret(&mut found.secret, len, bytes, 16)?,
            0x58 if *bytes.first()? == 32 => {
                bytes = &bytes[1..];
                found.blobs[fields - 1] = Some((name, len - bytes.len()));
                bytes = if name == b'q' {
                    take_secret(&mut found.secret, len, bytes, 32)?
                } else {
                    bytes.get(32..)?
                };
            }
            0x60..=0x77 => bytes = bytes.get(usize::from(value - 0x60)..)?,
            0x78 if *bytes.first()? >= 24 => bytes = bytes.get(1 + usize::from(bytes[0])..)?,
            0x79 if *bytes.first()? != 0 => {
                let len = u16::from_be_bytes(bytes.get(..2)?.try_into().ok()?);
                bytes = bytes.get(2 + usize::from(len)..)?;
            }
            _ => return None,
        }
    }
    Some(found)
}

fn take_secret<'a>(
    secret: &mut Option<Range<usize>>,
    len: usize,
    bytes: &'a [u8],
    size: usize,
) -> Option<&'a [u8]> {
    let start = len - bytes.len();
    let rest = bytes.get(size..)?;
    secret
        .replace(start..start + size)
        .is_none()
        .then_some(rest)
}

// Checks everything except approval, so a result names a server but does not
// make it trusted. Overwrites the PSK in the offer text and copies both keys out.
fn parse(offer: &mut [u8], material: &mut [u8; 64]) -> Check<(u8, Region)> {
    let mut public = Zeroizing::new([[0; 32]; 2]);
    let (fields, info) = decode(offer, material, &mut public)?;
    let [server, disco] = &*public;
    if *server == [0; 32] || *disco == [0; 32] || disco == server {
        return Err("offer");
    }
    if info.preshared_key.is_none() {
        return Err("psk");
    }
    if material[32..] == [0; 32] || fields.region_id {
        return Err("offer");
    }
    let [region] = <[Region; 1]>::try_from(info.region).map_err(|_| "offer")?;
    if region.nodes.len() != 1 {
        return Err("offer");
    }
    material[..32].copy_from_slice(server);
    Ok((fields.present, region))
}

fn decode(
    offer: &mut [u8],
    material: &mut [u8; 64],
    public: &mut [[u8; 32]; 2],
) -> Check<(Fields, ConnInfo)> {
    let body = offer.strip_prefix(b"tc").ok_or("offer")?;
    if body.len() > (65536usize * 4).div_ceil(3) {
        return Err("offer");
    }
    let mut bytes = Zeroizing::new(Vec::new());
    URL_SAFE_NO_PAD
        .decode_vec(body, &mut bytes)
        .map_err(|_| "offer")?;
    let fields = compact_fields(&bytes).ok_or("offer")?;
    // Keep the structure for native validation, but redact every key-sized blob
    // whatever its name: the shared parser copies it through CBOR scratch and
    // by-value moves. WipeOnFree and the stack scrub cover any other encoding.
    if let Some(range) = fields.secret.clone() {
        let secret = &mut bytes[range];
        material[32..32 + secret.len()].copy_from_slice(secret);
        secret.zeroize();
    }
    for (name, start) in fields.blobs.iter().flatten().copied() {
        let blob = &mut bytes[start..start + 32];
        match name {
            b'p' => public[0].copy_from_slice(blob),
            b'k' => public[1].copy_from_slice(blob),
            _ => (),
        }
        blob.zeroize();
    }
    URL_SAFE_NO_PAD
        .encode_slice(&*bytes, &mut offer[2..])
        .map_err(|_| "offer")?;
    drop(bytes);
    let text = std::str::from_utf8(offer).map_err(|_| "offer")?;
    let info = protocol::parse_addr(text).map_err(|e| match e.downcast_ref() {
        Some(Error::UnsupportedHybrid) => "hybrid",
        _ => "offer",
    })?;
    Ok((fields, info))
}

#[inline(never)]
fn inspect(offer: &mut [u8]) -> Check<[u8; 32]> {
    let mut material = Zeroizing::new([0; 64]);
    let result = parse(offer, &mut material);
    offer.zeroize();
    let (_, region) = result?;
    region.validate().map_err(|_| "offer")?;
    let mut key = [0; 32];
    key.copy_from_slice(&material[..32]);
    Ok(key)
}

/// Returns the server key an invitation names. The key is not yet trusted.
#[wasm_bindgen]
pub fn validate_invitation(offer: &mut [u8]) -> Check<Vec<u8>> {
    let result = inspect(offer).map(|key| key.to_vec());
    zeroize::zeroize_stack::<32768>();
    result
}

#[wasm_bindgen]
pub struct ApprovedNode(Node);

#[wasm_bindgen]
impl ApprovedNode {
    #[wasm_bindgen(constructor)]
    pub fn new(
        host_name: String,
        cert_name: String,
        ipv4: String,
        ipv6: String,
        stun_port: i32,
        derp_port: i32,
    ) -> Self {
        Self(Node {
            host_name,
            cert_name,
            ipv4,
            ipv6,
            stun_port,
            derp_port,
            ..Node::default()
        })
    }

    pub fn invitation(self, identity: &Identity, psk: &mut [u8]) -> Check<JsValue> {
        // Copy into JS before dropping the Rust allocation, not via a freed String ABI.
        let address = self.address(identity, psk);
        // The base64 encoder also leaves invitation text in its retired stack frame.
        zeroize::zeroize_stack::<32768>();
        Ok(JsValue::from_str(&Zeroizing::new(address?)))
    }
}

impl ApprovedNode {
    #[inline(never)]
    fn address(self, identity: &Identity, psk: &mut [u8]) -> Check<String> {
        let key = <[u8; 32]>::try_from(&*psk).map(PresharedKey::from);
        psk.zeroize();
        ConnInfo {
            server_public: identity.0.public(),
            server_disco_public: Some(identity.0.discovery_key()),
            preshared_key: Some(key.map_err(|_| "policy")?),
            region: vec![Region {
                nodes: vec![self.0],
                ..Region::default()
            }],
            region_id: 0,
        }
        .addr()
        .map_err(|_| "policy")
    }
}

#[wasm_bindgen]
impl ApprovedNode {
    pub fn decode(self, offer: &mut [u8], material: &js_sys::Uint8Array) -> Check<u8> {
        let result = self.copy_material(offer, material);
        zeroize::zeroize_stack::<32768>();
        result
    }
}

impl ApprovedNode {
    #[inline(never)]
    fn copy_material(&self, offer: &mut [u8], material: &js_sys::Uint8Array) -> Check<u8> {
        // Avoid leaving a PSK in wasm-bindgen's freed slice transfer buffer.
        let mut output = Zeroizing::new([0; 64]);
        let result = self.validate(offer, &mut output);
        offer.zeroize();
        let present = result?;
        if material.length() != 64 {
            return Err("policy");
        }
        material.copy_from(&output[..]);
        Ok(present)
    }
}

impl ApprovedNode {
    fn validate(&self, offer: &mut [u8], material: &mut [u8; 64]) -> Check<u8> {
        let (present, region) = parse(offer, material)?;
        let node = &region.nodes[0];
        let approved = &self.0;
        if node.host_name != approved.host_name
            || node.cert_name != approved.cert_name
            || node.ipv4 != approved.ipv4
            || node.ipv6 != approved.ipv6
            || node.stun_port != approved.stun_port
            || node.derp_port != approved.derp_port
        {
            return Err("unapproved");
        }
        Ok(present)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_and_browser_accept_both_node_forms() {
        let id = Identity::generate();
        let node = || {
            ApprovedNode(Node {
                host_name: "localhost".into(),
                ..Node::default()
            })
        };
        let mut psk = [3; 32];
        let compact = node().address(&id, &mut psk).unwrap();
        assert!(psk == [0; 32]);
        let mut explicit = URL_SAFE_NO_PAD.decode(&compact[2..]).unwrap();
        let suffix = b"\xa1\x61h\x69localhost";
        assert!(explicit.ends_with(suffix));
        let offset = explicit.len() - suffix.len();
        explicit[offset] = 0xa6;
        explicit.extend_from_slice(b"\x61t\x60\x614\x60\x616\x60\x61s\0\x61d\0");
        let old = format!("tc{}", URL_SAFE_NO_PAD.encode(explicit));
        for offer in [compact, old] {
            let address = protocol::Address::parse(&offer).unwrap();
            assert!(address.peer_key() == id.0.public_key());
            let mut material = [0; 64];
            let mut encoded = offer.into_bytes();
            assert!(node().validate(&mut encoded, &mut material).is_ok());
            assert!(material[..32] == id.0.public() && material[32..] == [3; 32]);
        }
    }

    const COMPACT: &str = concat!(
        "a4617058200101010101010101010101010101010101010101010101010101010101010101",
        "616b58200202020202020202020202020202020202020202020202020202020202020202",
        "617158200303030303030303030303030303030303030303030303030303030303030303",
        "617281a1614e81a16168696c6f63616c686f7374"
    );

    fn offer(hex: &str) -> Vec<u8> {
        format!("tc{}", URL_SAFE_NO_PAD.encode(hex::decode(hex).unwrap())).into_bytes()
    }

    #[test]
    fn inspect_classifies_go_invitations() {
        let cases: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../../interop/fixtures/addresses.json")).unwrap();
        let id = protocol::Identity::from_secret([0x40; 32]).unwrap();
        for case in cases {
            let expected = match case["Name"].as_str().unwrap() {
                "embedded" => Ok(id.public()),
                "region-id" => Err("offer"),
                "no-psk" => Err("psk"),
                "hybrid" | "hybrid-no-psk" => Err("hybrid"),
                name => panic!("unclassified fixture {name}"),
            };
            let mut text = case["Go"].as_str().unwrap().as_bytes().to_vec();
            assert_eq!(inspect(&mut text), expected, "{}", case["Name"]);
            assert!(text.iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn inspect_rejects_malformed_invitations() {
        assert_eq!(inspect(&mut offer(COMPACT)), Ok([1; 32]));
        let key = |n: &str| n.repeat(32);
        let hybrid = COMPACT.replacen("a4", "a5", 1) + "6179f5";
        assert_eq!(inspect(&mut offer(&hybrid)), Err("hybrid"));
        for bad in [
            COMPACT.to_owned() + "00",
            hybrid.clone() + "00",
            hybrid.replacen("a5", "a6", 1) + "6179f5",
            COMPACT.replacen("a4", "a5", 1) + "616900",
            COMPACT.replace("617158", "617150"),
            COMPACT.replace(&key("02"), &key("01")),
            COMPACT.replace(&key("01"), &key("00")),
            COMPACT.replace(&key("02"), &key("00")),
            COMPACT.replace(&key("03"), &key("00")),
            COMPACT.replace("a16168696c6f63616c686f7374", "a0"),
            COMPACT.replace("6c6f63616c", "6c6f20616c"),
            COMPACT.replace("a161686", "a26178f561686"),
        ] {
            assert_eq!(inspect(&mut offer(&bad)), Err("offer"));
        }
        for bad in ["", "tc", "xx", "tc=", "tc++//"] {
            assert_eq!(inspect(&mut bad.as_bytes().to_vec()), Err("offer"));
        }
    }

    #[test]
    fn validate_refuses_an_unapproved_node() {
        let node = Node {
            host_name: "other".into(),
            ..Node::default()
        };
        let result = ApprovedNode(node).validate(&mut offer(COMPACT), &mut [0; 64]);
        assert_eq!(result, Err("unapproved"));
    }
}
