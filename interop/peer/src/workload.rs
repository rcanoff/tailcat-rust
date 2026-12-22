use anyhow::{Result, ensure};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) const SIZE: usize = 2 << 20;

pub(crate) fn usage() -> io::Result<(f64, i64)> {
    let mut ru = std::mem::MaybeUninit::uninit();
    // SAFETY: getrusage initializes the complete output on success.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, ru.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let ru = unsafe { ru.assume_init() };
    let ms = |t: libc::timeval| t.tv_sec as f64 * 1000.0 + t.tv_usec as f64 / 1000.0;
    let unit = if cfg!(target_os = "macos") { 1024 } else { 1 };
    Ok((ms(ru.ru_utime) + ms(ru.ru_stime), ru.ru_maxrss / unit))
}

pub(crate) fn payload(seed: u8, size: usize) -> Vec<u8> {
    let mut data = vec![0; size];
    fill_payload(&mut data, seed, 0);
    data
}

pub(crate) fn fill_payload(data: &mut [u8], seed: u8, offset: usize) {
    for (word, bytes) in data.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let [a, b, c, _] = ((offset + word * 4) as u32).to_le_bytes();
        *bytes = [a, b, c, seed];
    }
}

pub(crate) async fn send(stream: &mut (impl AsyncWrite + Unpin), seed: u8) -> Result<()> {
    stream.write_all(&payload(seed, SIZE)).await?;
    stream.shutdown().await?;
    Ok(())
}

pub(crate) async fn receive(stream: &mut (impl AsyncRead + Unpin), seed: u8) -> Result<()> {
    let mut data = Vec::with_capacity(SIZE + 1);
    stream.take(SIZE as u64 + 1).read_to_end(&mut data).await?;
    ensure!(data == payload(seed, SIZE), "corrupt or truncated stream");
    Ok(())
}
