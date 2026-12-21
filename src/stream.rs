pub(crate) mod limits;
use crate::PeerKey;
use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    sync::OwnedSemaphorePermit,
};

// Pipe operations register the actor like any other Tokio consumer. Notify
// retains a permit even if a writer wakes us between polling and selecting.
#[derive(Default)]
pub(crate) struct PipeReady(pub(crate) tokio::sync::Notify);
impl futures_util::task::ArcWake for PipeReady {
    fn wake_by_ref(this: &Arc<Self>) {
        this.0.notify_one();
    }
}

struct Live {
    pipe: DuplexStream,
    // Remains charged until both the application and TCP actor release their buffers.
    _slot: Arc<OwnedSemaphorePermit>,
}
type State = Mutex<Result<Live, io::ErrorKind>>;

// A FIN may retire a socket before the application drains its bytes. Keep
// weak handles to the application halves, never another owner of their data.
#[derive(Clone)]
pub(crate) struct StreamControl {
    pub(crate) peer: PeerKey,
    state: Weak<State>,
}
impl StreamControl {
    pub(crate) fn live(&self) -> bool {
        self.state
            .upgrade()
            .is_some_and(|s| s.lock().unwrap().is_ok())
    }
    pub(crate) fn abort(&self, reason: io::ErrorKind) {
        if let Some(state) = self.state.upgrade() {
            let mut state = state.lock().unwrap();
            if state.is_ok() {
                let old = std::mem::replace(&mut *state, Err(reason));
                drop(state);
                drop(old);
            }
        }
    }
}

/// A TCP byte stream. Shutting down the writer leaves the reader usable.
pub struct Stream {
    state: Arc<State>,
    peer: PeerKey,
}
impl Stream {
    pub(crate) fn is_open(&self) -> bool {
        self.state.lock().unwrap().is_ok()
    }
    pub(crate) fn new(
        pipe: DuplexStream,
        peer: PeerKey,
        slot: Arc<OwnedSemaphorePermit>,
    ) -> (Self, StreamControl) {
        let state = Arc::new(Mutex::new(Ok(Live { pipe, _slot: slot })));
        let control = StreamControl {
            peer,
            state: Arc::downgrade(&state),
        };
        (Self { state, peer }, control)
    }
    // Revoke and each nonblocking I/O poll are serialized; never hold across await.
    fn poll_io<T>(
        &self,
        op: impl FnOnce(Pin<&mut DuplexStream>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let mut state = self.state.lock().unwrap();
        let live = state.as_mut().map_err(|reason| io::Error::from(*reason))?;
        op(Pin::new(&mut live.pipe))
    }
    /// The identity of the WireGuard peer that authenticated this stream.
    pub fn peer_key(&self) -> PeerKey {
        self.peer
    }
}
impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_io(|pipe| pipe.poll_read(cx, buf))
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_io(|pipe| pipe.poll_write(cx, buf))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_io(|pipe| pipe.poll_flush(cx))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_io(|pipe| pipe.poll_shutdown(cx))
    }
}
