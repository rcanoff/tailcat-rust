//! One TCP stream. Its directions run separately, and `close` ends both.
use crate::{
    endpoint::{Operation, Shared, release, settle},
    native_error,
};
use napi::{
    Env,
    bindgen_prelude::{Buffer, BufferSlice, PromiseRaw, ToNapiValue},
};
use napi_derive::napi;
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};
use tailcat_rust::{Error, PeerKey, Stream};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf, split},
    sync::Mutex,
};

/// The most bytes that one call moves.
const MAX_TRANSFER: usize = 64 * 1024;

/// Each direction has its own lock, so a blocked write never delays a read. A second call in
/// the same direction is refused instead of queued.
struct Halves<S> {
    reader: Mutex<ReadHalf<S>>,
    writer: Mutex<WriteHalf<S>>,
}

/// The outer error is about the handle, the inner one about the connection.
type Transfer<R> = Result<io::Result<R>, Error>;

impl<S: AsyncRead + AsyncWrite> Halves<S> {
    fn new(stream: S) -> Self {
        let (reader, writer) = split(stream);
        Self {
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
        }
    }

    async fn read(&self) -> Transfer<Option<Buffer>> {
        let mut reader = self.reader.try_lock().map_err(|_| Error::Capacity)?;
        let mut bytes = Vec::with_capacity(MAX_TRANSFER);
        let read = reader.read_buf(&mut bytes).await;
        // JavaScript takes over this allocation, so a short read must not keep all of it.
        bytes.shrink_to_fit();
        Ok(read.map(|count| (count > 0).then(|| bytes.into())))
    }

    async fn write(&self, chunk: Vec<u8>) -> Transfer<()> {
        let mut writer = self.writer.try_lock().map_err(|_| Error::Capacity)?;
        Ok(writer.write_all(&chunk).await)
    }

    async fn end(&self) -> Transfer<()> {
        let mut writer = self.writer.try_lock().map_err(|_| Error::Capacity)?;
        Ok(writer.shutdown().await)
    }
}

/// Dropping it without `close` also closes the stream, once no call is pending.
#[napi]
pub struct NativeStream {
    halves: Arc<Shared<Halves<Stream>>>,
    peer: PeerKey,
}

impl NativeStream {
    pub(crate) fn new(stream: Stream) -> Self {
        Self {
            peer: stream.peer_key(),
            halves: Shared::new(Halves::new(stream)),
        }
    }

    fn transfer<'env, A: Send + 'static, R: ToNapiValue + Send + 'static>(
        &self,
        env: &'env Env,
        argument: Result<A, Error>,
        operation: impl for<'a> FnOnce(&'a Halves<Stream>, A) -> Operation<'a, io::Result<R>>
        + Send
        + 'static,
    ) -> napi::Result<PromiseRaw<'env, R>> {
        let halves = self.halves.clone();
        env.spawn_future(async move {
            let argument = argument.map_err(native_error)?;
            let result = halves.run(argument, operation).await;
            result.map_err(native_error)?.map_err(io_error)
        })
    }
}

#[napi]
impl NativeStream {
    #[napi]
    pub fn peer_key<'env>(&self, env: &'env Env) -> napi::Result<BufferSlice<'env>> {
        BufferSlice::copy_from(env, self.peer.to_bytes())
    }

    /// Waits for the next bytes. `null` means that the peer finished writing.
    #[napi]
    pub fn read<'env>(&self, env: &'env Env) -> napi::Result<PromiseRaw<'env, Option<Buffer>>> {
        self.transfer(env, Ok(()), |halves, ()| Box::pin(halves.read()))
    }

    /// Copies the chunk before it returns, then waits until all of it is buffered for sending.
    #[napi]
    pub fn write<'env>(&self, env: &'env Env, chunk: &[u8]) -> napi::Result<PromiseRaw<'env, ()>> {
        let fits = chunk.len() <= MAX_TRANSFER;
        let chunk = fits.then(|| chunk.to_vec()).ok_or(Error::Capacity);
        self.transfer(env, chunk, |halves, chunk| Box::pin(halves.write(chunk)))
    }

    /// Finishes writing. Reads still work.
    #[napi]
    pub fn end<'env>(&self, env: &'env Env) -> napi::Result<PromiseRaw<'env, ()>> {
        self.transfer(env, Ok(()), |halves, ()| Box::pin(halves.end()))
    }

    /// Reports whether a stream that was just delivered is still usable. Revocation or shutdown
    /// can end it on the way to JavaScript. Also false while a write is pending.
    #[napi]
    pub fn is_open(&self) -> bool {
        let open = self.halves.read(|halves| {
            // Flushing a core stream only checks its state, so it never registers the waker.
            let mut context = Context::from_waker(Waker::noop());
            halves.writer.try_lock().is_ok_and(|mut writer| {
                matches!(
                    Pin::new(&mut *writer).poll_flush(&mut context),
                    Poll::Ready(Ok(()))
                )
            })
        });
        open.unwrap_or(false)
    }

    /// Ends pending calls, then drops the stream. Bytes that were already written are still sent.
    #[napi]
    pub fn close<'env>(&self, env: &'env Env) -> napi::Result<PromiseRaw<'env, ()>> {
        settle(env, self.halves.clone().close(release))
    }
}

/// The core reports revocation and endpoint shutdown as these two kinds.
fn io_error(error: io::Error) -> napi::Error {
    napi::Error::from_reason(match error.kind() {
        io::ErrorKind::PermissionDenied => "PermissionDenied",
        io::ErrorKind::ConnectionAborted => "Closed",
        _ => "Io",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::pin;
    use tokio::io::duplex;

    fn poll<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
        future.poll(&mut Context::from_waker(Waker::noop()))
    }

    #[test]
    fn directions_block_separately_and_close_ends_both() {
        let (near, far) = duplex(4);
        let (near, far) = (Shared::new(Halves::new(near)), Halves::new(far));
        let read = || near.run((), |halves, ()| Box::pin(halves.read()));
        let received = |result: Poll<Transfer<Option<Buffer>>>| match result {
            Poll::Ready(Ok(Ok(bytes))) => bytes.map(Vec::from),
            _ => panic!("the read did not finish"),
        };

        let mut write = pin!(near.run(b"12345".to_vec(), |halves, chunk| {
            Box::pin(halves.write(chunk))
        }));
        assert!(poll(write.as_mut()).is_pending(), "the pipe holds 4 bytes");
        let mut first = pin!(read());
        assert!(poll(first.as_mut()).is_pending());
        let refused = poll(pin!(read()));
        assert!(matches!(refused, Poll::Ready(Err(Error::Capacity))));

        assert!(poll(pin!(far.write(b"ok".to_vec()))).is_ready());
        assert_eq!(received(poll(first)).unwrap(), b"ok", "a write blocks");
        let mut second = pin!(read());
        assert!(poll(second.as_mut()).is_pending());

        let mut close = pin!(near.clone().close(release));
        assert!(poll(close.as_mut()).is_pending(), "calls are still pending");
        assert!(matches!(poll(write), Poll::Ready(Err(Error::Closed))));
        assert!(matches!(poll(second), Poll::Ready(Err(Error::Closed))));
        assert_eq!(poll(close), Poll::Ready(Ok(())));

        assert_eq!(received(poll(pin!(far.read()))).unwrap(), b"1234");
        assert_eq!(received(poll(pin!(far.read()))), None, "still owned");
    }
}
