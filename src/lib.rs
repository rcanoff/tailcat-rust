#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![forbid(unsafe_code)]
#![deny(clippy::dbg_macro, clippy::todo, clippy::unimplemented)]

mod admission;
mod client;
mod derp;
mod discovery;
mod error;
mod listener;
mod protocol;
mod relay_map;
mod runtime;
mod server;
mod stream;
mod wire;

pub use admission::Admission;
pub use client::{Client, ClientConfig};
pub use discovery::{Path, UdpMode};
pub use error::{Error, Result};
pub use listener::Listener;
pub use protocol::{Address, Identity, Node, PeerKey, PresharedKey, Region};
pub use runtime::{PeerStatus, PingResult, RuntimeStatus};
pub use server::{Server, ServerConfig};
pub use stream::{Stream, TcpBufferSize};
