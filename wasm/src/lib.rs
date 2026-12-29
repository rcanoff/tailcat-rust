mod session;
mod tcp;

type Check<T> = Result<T, &'static str>;

use boringtun::{
    noise::{Tunn, TunnResult},
    x25519::{PublicKey, StaticSecret},
};
use wasm_bindgen::prelude::*;
use web_time::{Instant, SystemTime};

fn secret() -> StaticSecret {
    let mut bytes = [0; 32];
    getrandom::getrandom(&mut bytes).unwrap();
    StaticSecret::from(bytes)
}

#[wasm_bindgen]
pub struct Probe {
    start: Instant,
    wall: SystemTime,
    tunnel: Tunn,
}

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
