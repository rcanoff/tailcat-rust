use crate::{
    Check,
    protocol::{self, ConnInfo, Node, PresharedKey, Region},
    session::Identity,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

// Native decoding normalizes omissions and accepts indefinite CBOR. Check only
// representation constraints here, before allocating the native value tree.
// All containers in this subset are maps or singleton arrays of maps.
fn compact_fields(mut bytes: &[u8]) -> Option<(u8, usize)> {
    let len = bytes.len();
    let mut secret = None;
    let mut present = 0;
    let mut fields = 0;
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
            b'p' | b'k' | b'q' | b'y' | b'r' | b'N' => (),
            _ => present |= 1 << b"ht46sd".iter().position(|&n| n == name)?,
        }
        let (&value, rest) = bytes.split_first()?;
        bytes = rest;
        match value {
            0x81 | 0xf4 | 0x20 | 0..=23 => (),
            0x18 if *bytes.first()? >= 24 => bytes = &bytes[1..],
            0x19 if *bytes.first()? != 0 => bytes = bytes.get(2..)?,
            0x58 if *bytes.first()? == 32 => {
                if name == b'q' && secret.replace(len - bytes.len() + 1).is_some() {
                    return None;
                }
                bytes = bytes.get(33..)?;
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
    Some((present, secret?))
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
        let address = Zeroizing::new(self.address(identity, psk)?);
        Ok(JsValue::from_str(&address))
    }
}

impl ApprovedNode {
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
        // Avoid leaving a PSK in wasm-bindgen's freed slice transfer buffer.
        let mut output = Zeroizing::new([0; 64]);
        let result = self.validate(offer, &mut output);
        offer.zeroize();
        if result.is_some() && material.length() == 64 {
            material.copy_from(&output[..]);
        } else {
            return Err("policy");
        }
        result.ok_or("policy")
    }
}

impl ApprovedNode {
    fn validate(&self, offer: &mut [u8], material: &mut [u8; 64]) -> Option<u8> {
        let text = std::str::from_utf8(offer).ok()?;
        let body = text.strip_prefix("tc")?;
        if body.len() > (65536usize * 4).div_ceil(3) {
            return None;
        }
        let mut bytes = Zeroizing::new(Vec::new());
        URL_SAFE_NO_PAD.decode_vec(body, &mut bytes).ok()?;
        let (present, offset) = compact_fields(&bytes)?;
        // Keep q out of CBOR scratch space and by-value ConnInfo moves. The
        // shared parser still checks the complete structure, including q.
        let secret = &mut bytes[offset..offset + 32];
        material[32..].copy_from_slice(secret);
        secret.zeroize();
        URL_SAFE_NO_PAD.encode_slice(&*bytes, &mut offer[2..]).ok()?;
        drop(bytes);
        let info = protocol::parse_addr(std::str::from_utf8(offer).ok()?).ok()?;
        let [region] = info.region.as_slice() else {
            return None;
        };
        let [node] = region.nodes.as_slice() else {
            return None;
        };
        let approved = &self.0;
        let disco = info.server_disco_public?;
        info.preshared_key.as_ref()?;
        if info.server_public == [0; 32]
            || disco == [0; 32]
            || disco == info.server_public
            || material[32..] == [0; 32]
            || node.host_name != approved.host_name
            || node.cert_name != approved.cert_name
            || node.ipv4 != approved.ipv4
            || node.ipv6 != approved.ipv6
            || node.stun_port != approved.stun_port
            || node.derp_port != approved.derp_port
        {
            return None;
        }
        material[..32].copy_from_slice(&info.server_public);
        Some(present)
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
            assert!(node().validate(&mut encoded, &mut material).is_some());
            assert!(material[..32] == id.0.public() && material[32..] == [3; 32]);
        }
    }
}
