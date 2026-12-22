//! Private native half of `tailcat-napi`. The TypeScript adapter validates arguments
//! and maps each error, named after its [`tailcat_rust::Error`] variant, to a public code.
#![deny(unsafe_code)]

pub mod endpoint;
pub mod stream;

use napi::{Env, bindgen_prelude::BufferSlice};
use napi_derive::napi;
use tailcat_rust::{Address, Error, Identity};
use zeroize::Zeroizing;

fn native_error(error: Error) -> napi::Error {
    napi::Error::from_reason(format!("{error:?}"))
}

/// Keeps the secret in Rust. Instances come only from the factories, never from `new`.
#[napi]
pub struct NativeIdentity(Identity);

#[napi]
impl NativeIdentity {
    #[napi(factory)]
    pub fn generate() -> Self {
        Self(Identity::generate())
    }

    /// Copies the bytes before returning, so later changes to the input have no effect.
    #[napi(factory)]
    pub fn from_secret(bytes: &[u8]) -> napi::Result<Self> {
        let secret: Zeroizing<[u8; 32]> = Zeroizing::new(
            bytes
                .try_into()
                .map_err(|_| native_error(Error::InvalidKey))?,
        );
        Identity::from_secret(*secret)
            .map(Self)
            .map_err(native_error)
    }

    #[napi]
    pub fn public_key<'env>(&self, env: &'env Env) -> napi::Result<BufferSlice<'env>> {
        BufferSlice::copy_from(env, self.0.public_key().to_bytes())
    }

    /// The returned copy belongs to JavaScript. The native temporary is wiped.
    #[napi]
    pub fn export_secret<'env>(&self, env: &'env Env) -> napi::Result<BufferSlice<'env>> {
        BufferSlice::copy_from(env, Zeroizing::new(self.0.export_secret()).as_slice())
    }
}

/// Parses offline, requires a PSK and returns the server's public key.
#[napi]
pub fn validate_invitation(env: &Env, text: String) -> napi::Result<BufferSlice<'_>> {
    let text = Zeroizing::new(text);
    let address = Address::parse(&text).map_err(native_error)?;
    BufferSlice::copy_from(env, address.peer_key().to_bytes())
}
