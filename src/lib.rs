//! An independent Rust implementation of Tailcat's TCP transport.
//! TCP streams are authenticated by peer key. The server rejects unknown peers by default.

mod admission;
mod client;
mod derp;
mod discovery;
mod error;
mod listener;
mod protocol;
mod runtime;
mod server;
mod stream;
mod wire;

pub use admission::Admission;
pub use client::{Client, ClientConfig};
pub use discovery::{Path, UdpMode};
pub use error::{Error, Result};
pub use listener::Listener;
pub use protocol::{Address, Identity, Node, PeerKey, Region};
pub use runtime::{PeerStatus, PingResult, RuntimeStatus};
pub use server::{Server, ServerConfig};
pub use stream::Stream;
