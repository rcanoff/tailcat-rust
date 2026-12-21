pub(crate) mod limits;
use crate::PeerKey;
use limits::BUFFER_SIZE;
use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll, Waker},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::OwnedSemaphorePermit,
};

/// Capacity of each TCP send and receive buffer, per stream on this endpoint.
/// The two endpoints can choose different sizes.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum TcpBufferSize {
    /// 128 KiB per direction.
    KiB128 = 128 * 1024,
    /// 256 KiB per direction.
    KiB256 = 256 * 1024,
    /// 1 MiB per direction (default).
    #[default]
    MiB1 = limits::MAX_TCP_BUFFER_SIZE,
}

// Pipe operations register the actor like any other Tokio consumer. Notify
// retains a permit even if a writer wakes us between polling and selecting.
#[derive(Default)]
pub(crate) struct PipeReady(pub(crate) tokio::sync::Notify);
impl futures_util::task::ArcWake for PipeReady {
    fn wake_by_ref(this: &Arc<Self>) {
        this.0.notify_one();
    }
}

// A ring never shifts or reallocates when the reader consumes a prefix and
// the writer fills it again. Only one side can be blocked at once: the
// reader on empty or the writer on full.
#[derive(Default)]
struct Ring {
    bytes: VecDeque<u8>,
    closed: bool,
    waiter: Option<Waker>,
}
impl Drop for Ring {
    fn drop(&mut self) {
        // Revocation drops the live buffers after releasing the state lock.
        if let Some(w) = self.waiter.take() {
            w.wake();
        }
    }
}

struct Live {
    rings: [Ring; 2],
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
    rx: usize,
}
impl Stream {
    // The actor and application are the only strong owners of this pair.
    pub(crate) fn is_detached(&self) -> bool {
        Arc::strong_count(&self.state) == 1
    }
    pub(crate) fn is_open(&self) -> bool {
        self.state.lock().unwrap().is_ok()
    }
    pub(crate) fn pair(
        peer: PeerKey,
        slot: Arc<OwnedSemaphorePermit>,
    ) -> (Self, Self, StreamControl) {
        let state = Arc::new(Mutex::new(Ok(Live {
            rings: Default::default(),
            _slot: slot,
        })));
        let control = StreamControl {
            peer,
            state: Arc::downgrade(&state),
        };
        let app = Self {
            state: state.clone(),
            peer,
            rx: 0,
        };
        let actor = Self { state, peer, rx: 1 };
        (app, actor, control)
    }

    // Serialize each poll with revocation. Never invoke a waker under the lock.
    fn poll_io<T>(
        &self,
        channel: usize,
        cx: &Context<'_>,
        op: impl FnOnce(&mut Ring) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let mut state = self.state.lock().unwrap();
        let live = state.as_mut().map_err(|reason| io::Error::from(*reason))?;
        let ring = &mut live.rings[channel];
        let result = op(ring);
        if result.is_pending() {
            if !ring
                .waiter
                .as_ref()
                .is_some_and(|w| w.will_wake(cx.waker()))
            {
                let old = ring.waiter.replace(cx.waker().clone());
                drop(state);
                drop(old);
            }
        } else {
            let wake = ring.waiter.take();
            drop(state);
            if let Some(w) = wake {
                w.wake();
            }
        }
        result
    }
    /// The identity of the WireGuard peer that authenticated this stream.
    pub fn peer_key(&self) -> PeerKey {
        self.peer
    }
}
impl Drop for Stream {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap();
        let Ok(live) = state.as_mut() else { return };
        let wake = live.rings.each_mut().map(|ring| {
            ring.closed = true;
            ring.waiter.take()
        });
        drop(state);
        for w in wake.into_iter().flatten() {
            w.wake();
        }
    }
}
impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_io(self.rx, cx, |ring| {
            let count = buf.remaining().min(ring.bytes.len());
            if count == 0 && !ring.closed && buf.remaining() != 0 {
                return Poll::Pending;
            }
            let (a, b) = ring.bytes.as_slices();
            let first = count.min(a.len());
            buf.put_slice(&a[..first]);
            buf.put_slice(&b[..count - first]);
            ring.bytes.drain(..count);
            Poll::Ready(Ok(()))
        })
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_io(1 - self.rx, cx, |ring| {
            if ring.closed {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let n = buf.len().min(BUFFER_SIZE - ring.bytes.len());
            if n == 0 && !buf.is_empty() {
                return Poll::Pending;
            }
            if n > 0 && ring.bytes.capacity() == 0 {
                ring.bytes.reserve_exact(BUFFER_SIZE);
            }
            ring.bytes.extend(&buf[..n]);
            Poll::Ready(Ok(n))
        })
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(
            self.state
                .lock()
                .unwrap()
                .as_ref()
                .map(|_| ())
                .map_err(|kind| io::Error::from(*kind)),
        )
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_io(1 - self.rx, cx, |ring| {
            ring.closed = true;
            Poll::Ready(Ok(()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::Semaphore,
    };

    #[tokio::test]
    async fn repeated_partial_drains_do_not_grow_either_backing_allocation() {
        let slot = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let key = crate::Identity::generate().public_key();
        let (mut a, mut b, _) = Stream::pair(key, Arc::new(slot));
        let data = vec![42; BUFFER_SIZE];
        a.write_all(&data).await.unwrap();
        b.write_all(&data).await.unwrap();
        for n in 1..=512 {
            let mut chunk = [0; 512];
            a.read_exact(&mut chunk[..n]).await.unwrap();
            assert_eq!(chunk[..n], data[..n]);
            b.write_all(&chunk[..n]).await.unwrap();
            b.read_exact(&mut chunk[..n]).await.unwrap();
            assert_eq!(chunk[..n], data[..n]);
            a.write_all(&chunk[..n]).await.unwrap();
            let guard = a.state.lock().unwrap();
            let rings = &guard.as_ref().unwrap().rings;
            for ring in rings {
                assert_eq!(ring.bytes.len(), BUFFER_SIZE);
                assert_eq!(ring.bytes.capacity(), BUFFER_SIZE);
            }
        }
        let mut write = std::pin::pin!(a.write_u8(0));
        assert!(futures_util::poll!(&mut write).is_pending());
        drop(b);
        assert_eq!(write.await.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }
}
