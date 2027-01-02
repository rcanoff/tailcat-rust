// Only the browser-facing subset of these native modules is reachable here.
#[allow(dead_code)]
#[path = "../../src/admission.rs"]
mod admission;
#[allow(dead_code)]
#[path = "../../src/error.rs"]
mod error;
#[allow(dead_code)]
#[path = "../../src/protocol.rs"]
mod protocol;
#[allow(dead_code)]
#[path = "../../src/wire_codec.rs"]
mod wire;
use error::{Error, Result};
use protocol::PeerKey;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{Ordering, compiler_fence};

mod pairing;
mod session;
mod tcp;

type Check<T> = Result<T, &'static str>;

/// Clears every heap block before freeing it. The shared native parser and its
/// CBOR reader drop plain copies of whatever an invitation holds, so wiping by
/// field or by refusal reason always misses a case.
struct WipeOnFree;

#[global_allocator]
static ALLOCATOR: WipeOnFree = WipeOnFree;

// SAFETY: System does the allocation. A block is only written while the caller
// still owns it. The default realloc moves blocks through alloc and dealloc.
unsafe impl GlobalAlloc for WipeOnFree {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        unsafe {
            // Volatile writes may not be removed, even just before a free. They
            // never read, so the block may hold uninitialized bytes.
            for at in 0..layout.size() {
                block.add(at).write_volatile(0);
            }
            compiler_fence(Ordering::SeqCst);
            System.dealloc(block, layout);
        }
    }
}

#[cfg(any(test, feature = "preflight"))]
use boringtun::x25519::StaticSecret;
#[cfg(feature = "preflight")]
use boringtun::{
    noise::{Tunn, TunnResult},
    x25519::PublicKey,
};
#[cfg(feature = "preflight")]
use wasm_bindgen::prelude::*;
#[cfg(feature = "preflight")]
use web_time::{Instant, SystemTime};

#[cfg(any(test, feature = "preflight"))]
fn secret() -> StaticSecret {
    let mut bytes = [0; 32];
    getrandom::getrandom(&mut bytes).unwrap();
    StaticSecret::from(bytes)
}

#[cfg(feature = "preflight")]
#[wasm_bindgen]
pub struct Probe {
    start: Instant,
    wall: SystemTime,
    tunnel: Tunn,
}

#[cfg(feature = "preflight")]
#[wasm_bindgen]
impl Probe {
    pub fn begin() -> Probe {
        let local = secret();
        let peer = PublicKey::from(&secret());
        assert!(PublicKey::from(&local) != peer);
        let mut tunnel = Tunn::new(local, peer, None, None, 1, None);
        let mut packet = [0; 256];
        assert!(
            matches!(tunnel.format_handshake_initiation(&mut packet, false), TunnResult::WriteToNetwork(frame) if frame.len() == 148)
        );
        Probe {
            start: Instant::now(),
            wall: SystemTime::now(),
            tunnel,
        }
    }

    pub fn finish(mut self) -> bool {
        let now = SystemTime::now();
        self.start.elapsed().as_millis() > 0
            && now > self.wall
            && (now
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs_f64()
                * 1000.0
                - js_sys::Date::now())
            .abs()
                < 1000.0
            && matches!(self.tunnel.update_timers(&mut [0; 256]), TunnResult::Done)
    }
}
