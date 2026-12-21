//! An independent Rust implementation of Tailcat's TCP transport.
//!
//! Unpublished extraction for interoperability verification. These reference
//! interfaces are not the library's stable API.

mod derp;
mod error;
mod protocol;
pub mod runtime;

pub use error::{Error, Result};
pub use protocol::{Address, Identity, Node, PeerKey, Region};
pub use runtime::{Client, ClientConfig, Server, ServerConfig};
