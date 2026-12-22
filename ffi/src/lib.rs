//! Private C interface for the Swift package. See `include/CTailcat.h` for ownership.
#![deny(missing_docs)]
#![forbid(unsafe_code)]
#![deny(clippy::dbg_macro, clippy::todo, clippy::unimplemented)]

mod forward;
mod session;

use safer_ffi::prelude::*;
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
};
use tailcat_rust::{Address, Error, Identity, Result};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const CANCELLED: i32 = 19;
const INTERNAL_FAILURE: i32 = 20;

fn status(error: Error) -> i32 {
    match error {
        Error::InvalidKey => 1,
        Error::InvalidAddress => 2,
        Error::InvalidRegion => 3,
        Error::UnsupportedHybrid => 4,
        Error::PskRequired => 5,
        Error::UnapprovedRelay => 6,
        Error::MapUnavailable => 7,
        Error::RelayUnavailable => 8,
        Error::ProxyUnavailable => 9,
        Error::NetworkUnavailable => 10,
        Error::Tls => 11,
        Error::DiscoveryFailed => 12,
        Error::PortInUse => 13,
        Error::InvalidPort => 14,
        Error::Capacity => 15,
        Error::ConnectionRefused => 16,
        Error::TimedOut => 17,
        Error::Closed => 18,
        _ => INTERNAL_FAILURE,
    }
}

fn boundary<T>(operation: impl FnOnce() -> Result<T>) -> std::result::Result<T, i32> {
    catch_unwind(AssertUnwindSafe(operation))
        .map_err(|_| INTERNAL_FAILURE)?
        .map_err(status)
}

fn invitation(bytes: &[u8]) -> Result<Address> {
    let text = str::from_utf8(bytes).map_err(|_| Error::InvalidAddress)?;
    let address = Address::parse(text)?;
    if address.embedded_region().is_some() {
        return Err(Error::UnapprovedRelay);
    }
    Ok(address)
}

/// A single connect operation's cancellation signal.
#[derive_ReprC]
#[repr(opaque)]
pub struct CTailcatCancellation {
    token: CancellationToken,
}

/// One owner of an active endpoint.
#[derive_ReprC]
#[repr(opaque)]
pub struct CTailcatClient {
    session: Arc<session::Session>,
}

/// A loopback listener and all streams it accepted.
#[derive_ReprC]
#[repr(opaque)]
pub struct CTailcatTunnel {
    listener: forward::Listener,
}

/// Write the secret and public key in that order into exactly 64 bytes.
#[ffi_export]
pub fn tailcat_identity(mut output: c_slice::Mut<'_, u8>) -> i32 {
    boundary(|| {
        if output.len() != 64 {
            return Err(Error::InvalidKey);
        }
        let identity = Identity::generate();
        let secret = Zeroizing::new(identity.export_secret());
        output[..32].copy_from_slice(&secret[..]);
        output[32..].copy_from_slice(&identity.public_key().to_bytes());
        Ok(())
    })
    .err()
    .unwrap_or(0)
}

/// Validate a PSK invitation with a map region, without opening a socket.
#[ffi_export]
pub fn tailcat_validate(bytes: c_slice::Ref<'_, u8>) -> i32 {
    boundary(|| invitation(&bytes)).err().unwrap_or(0)
}

/// Create a cancellation signal before dispatching a blocking connect.
#[ffi_export]
pub fn tailcat_cancellation_new() -> Option<repr_c::Box<CTailcatCancellation>> {
    boundary(|| {
        Ok(Box::new(CTailcatCancellation {
            token: CancellationToken::new(),
        })
        .into())
    })
    .ok()
}

/// Signal cancellation from any thread, including before connect starts.
#[ffi_export]
pub fn tailcat_cancel(cancellation: &CTailcatCancellation) {
    cancellation.token.cancel();
}

/// Release a cancellation signal after all users have finished.
#[ffi_export]
pub fn tailcat_cancellation_free(cancellation: repr_c::Box<CTailcatCancellation>) {
    drop(cancellation);
}

/// Connect off the main thread, using a caller-trusted map or the default map.
#[ffi_export]
pub fn tailcat_connect(
    bytes: c_slice::Ref<'_, u8>,
    secret: c_slice::Ref<'_, u8>,
    relay_map_url: c_slice::Ref<'_, u8>,
    cancellation: &CTailcatCancellation,
    error: &mut i32,
) -> Option<repr_c::Box<CTailcatClient>> {
    let result = boundary(|| {
        let identity = Identity::from_secret(
            secret
                .as_slice()
                .try_into()
                .map_err(|_| Error::InvalidKey)?,
        )?;
        let address = invitation(&bytes)?;
        let map = match relay_map_url.as_slice() {
            [] => None,
            url if url.len() <= 8192 => Some(
                str::from_utf8(url)
                    .map_err(|_| Error::MapUnavailable)?
                    .to_owned(),
            ),
            _ => return Err(Error::MapUnavailable),
        };
        let request = session::Request {
            identity,
            address,
            map,
        };
        session::connect(request, &cancellation.token)
    });
    match result {
        Ok(Some(session)) => {
            *error = 0;
            Some(Box::new(CTailcatClient { session }).into())
        }
        failure => {
            *error = failure.err().unwrap_or(CANCELLED);
            None
        }
    }
}

/// Release one owner. Tunnels retain the endpoint independently.
#[ffi_export]
pub fn tailcat_client_free(client: repr_c::Box<CTailcatClient>) {
    drop(client);
}

/// Bind a new IPv4 loopback listener to a fixed remote service.
#[ffi_export]
pub fn tailcat_forward(
    client: &CTailcatClient,
    port: u16,
    error: &mut i32,
) -> Option<repr_c::Box<CTailcatTunnel>> {
    match boundary(|| forward::Listener::bind(&client.session, port)) {
        Ok(listener) => {
            *error = 0;
            Some(Box::new(CTailcatTunnel { listener }).into())
        }
        Err(code) => {
            *error = code;
            None
        }
    }
}

/// Return the local port assigned by the OS.
#[ffi_export]
pub fn tailcat_port(tunnel: &CTailcatTunnel) -> u16 {
    tunnel.listener.port
}

/// Request cancellation of the listener and its open connections.
#[ffi_export]
pub fn tailcat_tunnel_free(tunnel: repr_c::Box<CTailcatTunnel>) {
    drop(tunnel);
}

/// Schedule route refresh for all active sessions without waiting for recovery.
#[ffi_export]
pub fn tailcat_network_changed() {
    session::network_changed();
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn fixture(name: &str) -> String {
        let cases: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../../interop/fixtures/addresses.json")).unwrap();
        cases.iter().find(|case| case["Name"] == name).unwrap()["Go"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    #[test]
    fn validation_rejects_untrusted_relays_and_no_psk_opt_in() {
        for (name, code) in [
            ("region-id", 0),
            ("embedded", 6),
            ("no-psk", 5),
            ("hybrid", 4),
        ] {
            assert_eq!(tailcat_validate(fixture(name).as_bytes().into()), code);
        }
        assert_eq!(tailcat_validate([0xff].as_slice().into()), 2);
    }

    #[test]
    fn short_output_stays_untouched() {
        let mut short = [1; 63];
        assert_eq!(tailcat_identity(short.as_mut_slice().into()), 1);
        assert_eq!(short, [1; 63]);
    }

    #[test]
    fn cancellation_precedes_transport_setup_but_not_key_validation() {
        let token = tailcat_cancellation_new().unwrap();
        tailcat_cancel(&token);
        let mut error = 0;
        let address = fixture("region-id");
        for (length, expected) in [(31, 1), (32, CANCELLED)] {
            let result = tailcat_connect(
                address.as_bytes().into(),
                (&[1; 32][..length]).into(),
                b"".as_slice().into(),
                &token,
                &mut error,
            );
            assert!(result.is_none());
            assert_eq!(error, expected);
        }
        tailcat_cancellation_free(token);
    }
}
