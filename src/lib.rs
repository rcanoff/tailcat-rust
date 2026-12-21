//! An independent Rust implementation of Tailcat's TCP transport.
//!
//! Unpublished extraction for interoperability verification. These reference
//! interfaces are not the library's stable API.

pub mod derp;
pub mod protocol;
pub mod runtime;

pub use protocol::{PrivateKey, parse_addr};
pub use runtime::{Client, Server, ServerConfig};
