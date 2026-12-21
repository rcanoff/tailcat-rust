// Shared with the out-of-package transport benchmark. The TCP receive ring
// may coexist with a saved unread tail when TIME-WAIT expires.
pub(crate) const BUFFER_SIZE: usize = 64 * 1024;
pub(crate) const MAX_TCP_BUFFER_SIZE: usize = 1024 * 1024;
pub(crate) const MAX_CONNECTIONS: usize = 32;
pub(crate) const STREAM_BYTES: usize = 2 * BUFFER_SIZE + 3 * MAX_TCP_BUFFER_SIZE;
const _: () = assert!(STREAM_BYTES * MAX_CONNECTIONS <= 100 * 1024 * 1024);
