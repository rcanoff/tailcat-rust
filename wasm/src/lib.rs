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

mod pairing;
mod session;
mod tcp;

type Check<T> = Result<T, &'static str>;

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
