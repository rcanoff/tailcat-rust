use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::Value;
use tailcat_rust::{Address, Error, Identity, PeerKey};

fn fixtures() -> Vec<serde_json::Value> {
    serde_json::from_str(include_str!("../interop/fixtures/addresses.json")).unwrap()
}

#[test]
fn go_and_rust_invitations_preserve_the_same_classic_fields() {
    let id = Identity::from_secret([0x40; 32]).unwrap();
    for case in fixtures() {
        let go = case["Go"].as_str().unwrap();
        if case["Policy"] == "reject-hybrid" {
            assert_eq!(Address::parse(go).unwrap_err(), Error::UnsupportedHybrid);
            assert_eq!(
                Address::parse_allowing_no_psk(go).unwrap_err(),
                Error::UnsupportedHybrid
            );
            continue;
        }
        let free = case["Policy"] == "opt-in";
        let parse = if free {
            Address::parse_allowing_no_psk
        } else {
            Address::parse
        };
        for input in [go, case["Rust"].as_str().unwrap()] {
            if free {
                assert_eq!(Address::parse(input).unwrap_err(), Error::PskRequired);
            }
            let addr = parse(input).unwrap();
            assert_eq!(addr.peer_key(), id.public_key());
            assert_eq!(addr.discovery_key(), id.discovery_key());
            assert_ne!(addr.peer_key().to_bytes(), addr.discovery_key());
            assert_eq!(addr.has_psk(), !free);
            assert_eq!(addr, parse(&addr.encode()).unwrap());
            if case["Name"] == "embedded" {
                let node = &addr.embedded_region().unwrap().nodes[0];
                assert_eq!(node.host_name, "relay.invalid");
                assert_eq!(node.derp_port, 8443);
            } else {
                assert_eq!(addr.region_id(), Some(7));
                assert!(addr.embedded_region().is_none());
            }
        }
    }
}

#[test]
fn importing_a_secret_preserves_both_keys_without_disclosing_them() {
    let identity = Identity::generate();
    let secret = identity.export_secret();
    let restored = Identity::from_secret(secret).unwrap();
    assert_eq!(identity.public_key(), restored.public_key());
    assert_eq!(identity.discovery_key(), restored.discovery_key());
    assert!(Identity::from_secret([0; 32]).is_err());
    assert!(PeerKey::from_bytes([0; 32]).is_err());
    let text = fixtures()[0]["Go"].as_str().unwrap().to_owned();
    let address = Address::parse(&text).unwrap();
    let rejected = format!("{text}!sensitive-suffix");
    let error = Address::parse(&rejected).unwrap_err();
    let diagnostic = format!(
        "{address:?} {identity:?} {:?} {error} {error:?}",
        identity.public_key()
    );
    let psk: Vec<_> = (1u8..=32).collect();
    for fragment in [
        text,
        "sensitive-suffix".into(),
        hex::encode(secret),
        format!("{secret:?}"),
        hex::encode(&psk),
        format!("{psk:?}"),
    ] {
        assert!(!diagnostic.contains(&fragment));
    }
}

fn invitation(fields: Vec<(&str, Value)>) -> String {
    let mut raw = Vec::new();
    let value = Value::Map(
        fields
            .into_iter()
            .map(|(k, v)| (Value::Text(k.to_owned()), v))
            .collect(),
    );
    ciborium::ser::into_writer(&value, &mut raw).unwrap();
    format!("tc{}", URL_SAFE_NO_PAD.encode(raw))
}

#[test]
fn invitation_roundtrip_respects_canonical_size_limit() {
    // At 4096 nodes, a definite CBOR array has a three-byte header. An
    // indefinite array uses just two bytes including its trailing break.
    fn invitation_bytes(size: usize, streaming: bool, with_psk: bool) -> Vec<u8> {
        let mut raw = vec![if with_psk { 0xa4 } else { 0xa3 }];
        for (field, byte) in [(b'p', 1), (b'k', 2), (b'q', 3)] {
            if field == b'q' && !with_psk {
                continue;
            }
            raw.extend_from_slice(&[0x61, field, 0x58, 32]);
            raw.extend_from_slice(&[byte; 32]);
        }
        raw.extend_from_slice(b"\x61r\x81\xa1\x61N");
        if streaming {
            raw.push(0x9f);
        } else {
            raw.extend_from_slice(&[0x99, 0x10, 0x00]);
        }

        // Each {"h": hostname} occupies 15 or 16 bytes.
        let short = raw.len() + 4096 * 16 + usize::from(streaming) - size;
        for i in 0..4096 {
            if i < short {
                raw.extend_from_slice(b"\xa1\x61h\x6bone.invalid");
            } else {
                raw.extend_from_slice(b"\xa1\x61h\x6cnode.invalid");
            }
        }
        if streaming {
            raw.push(0xff);
        }
        assert_eq!(raw.len(), size);
        raw
    }

    for with_psk in [false, true] {
        let parse = if with_psk {
            Address::parse
        } else {
            Address::parse_allowing_no_psk
        };
        for streaming in [false, true] {
            for size in [65535, 65536, 65537] {
                let raw = invitation_bytes(size, streaming, with_psk);
                let input = format!("tc{}", URL_SAFE_NO_PAD.encode(raw));
                let canonical_size = size + usize::from(streaming);
                if canonical_size > 65536 {
                    assert_eq!(parse(&input), Err(Error::InvalidAddress));
                    continue;
                }
                let address = parse(&input).unwrap();
                assert_eq!(address.has_psk(), with_psk);
                let encoded = address.encode();
                let bytes = URL_SAFE_NO_PAD.decode(&encoded[2..]).unwrap();
                assert_eq!(bytes.len(), canonical_size);
                assert_eq!(parse(&encoded).unwrap(), address);
            }
        }
    }
}

#[test]
fn ambiguous_missing_zero_or_malformed_fields_never_reach_the_network() {
    let valid = vec![
        ("p", Value::Bytes(vec![1; 32])),
        ("k", Value::Bytes(vec![2; 32])),
        ("q", Value::Bytes(vec![3; 32])),
        ("i", 7.into()),
    ];
    for index in 0..4 {
        let mut fields = valid.clone();
        fields.remove(index);
        assert!(Address::parse(&invitation(fields)).is_err());
    }
    for index in 0..3 {
        for bytes in [vec![0; 32], vec![8; 31], vec![9; 33]] {
            let mut fields = valid.clone();
            fields[index].1 = Value::Bytes(bytes);
            assert!(Address::parse_allowing_no_psk(&invitation(fields)).is_err());
        }
    }
    let mut same = valid.clone();
    same[1].1 = same[0].1.clone();
    assert!(Address::parse(&invitation(same)).is_err());
    for extra in [
        vec![("y", true.into()), ("y", false.into())],
        vec![("Y", true.into())],
        vec![("q", Value::Null)],
        vec![("y", 1.into())],
    ] {
        let mut fields = valid.clone();
        fields.extend(extra);
        assert!(Address::parse_allowing_no_psk(&invitation(fields)).is_err());
    }
}

#[test]
fn malformed_fallbacks_are_rejected_even_with_a_valid_first_relay() {
    let node = || vec![(Value::from("h"), Value::from("relay.invalid"))];
    for (name, value) in [
        ("h", Value::from("relay.invalid\r\nHost: bad")),
        ("d", Value::from(65536)),
        ("s", Value::from(-2)),
        ("x", Value::from(true)),
        ("4", Value::from("not-an-ip")),
        ("t", Value::from("sha256-raw:0")),
    ] {
        let mut fallback = if name == "h" { Vec::new() } else { node() };
        fallback.push((Value::from(name), value));
        let region = Value::Map(vec![(
            Value::from("N"),
            Value::Array(vec![Value::Map(node()), Value::Map(fallback)]),
        )]);
        let input = invitation(vec![
            ("p", Value::Bytes(vec![1; 32])),
            ("k", Value::Bytes(vec![2; 32])),
            ("q", Value::Bytes(vec![3; 32])),
            ("r", Value::Array(vec![region])),
        ]);
        assert_eq!(Address::parse(&input).unwrap_err(), Error::InvalidRegion);
    }
}

#[tokio::test]
async fn oversized_embedded_invitation_fails_before_connecting() {
    use tailcat_rust::{Node, Region, Server, ServerConfig};
    let node = Node {
        host_name: "127.0.0.1".into(),
        ipv4: "127.0.0.1".into(),
        ipv6: "none".into(),
        ..Default::default()
    };
    let region = Region {
        nodes: vec![node; 2048],
        ..Default::default()
    };
    let result = Server::start(ServerConfig {
        region: Some(region),
        ..Default::default()
    })
    .await;
    assert!(matches!(result, Err(Error::InvalidAddress)));
}
