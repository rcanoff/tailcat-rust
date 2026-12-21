use tailcat_rust::{Identity, Node, Region};
mod relay;
#[path = "../../src/wire.rs"]
mod wire;
pub use relay::start_local_relay;
