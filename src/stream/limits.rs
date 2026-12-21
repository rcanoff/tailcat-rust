// Shared with the out-of-package transport benchmark. The TCP receive ring
// may coexist with a saved unread tail when TIME-WAIT expires.
pub(crate) const BUFFER_SIZE: usize = 64 * 1024;
pub(crate) const TCP_RX: usize = 48 * 1024;
pub(crate) const TCP_TX: usize = 32 * 1024;
pub(crate) const MAX_CONNECTIONS: usize = 32;
pub(crate) const STREAM_BYTES: usize = 2 * BUFFER_SIZE + 2 * TCP_RX + TCP_TX;
const _: () =
    assert!(STREAM_BYTES <= 256 * 1024 && STREAM_BYTES * MAX_CONNECTIONS <= 8 * 1024 * 1024);
