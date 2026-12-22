# Apple bridge

- Swift supplies no Tokio runtime. Share one bounded runtime here and keep transport policy in the parent crate. Do not install process-wide panic hooks.
- Keep the `safer-ffi` layouts, `include/CTailcat.h` and Swift status mapping in sync. A free consumes a handle only after all borrows end. Move owned values, never borrowed buffers, into tasks.
- Reserve a relay node key before starting discovery. Only identical connection settings may share that reservation. Each tunnel pins a single remote port; loopback is not an authentication boundary.
- Resolve this private workspace's lockfile separately. Compare new dependencies with the parent lock and refresh `BINDING_LICENSES.txt` before distributing a binary.
