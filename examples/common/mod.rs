use anyhow::{Context, Result, bail, ensure};
use std::{fs, io::Write, time::Duration};
use tailcat_rust::{Path, Region, Stream};
use tokio::io::AsyncReadExt;

pub const PORT: u16 = 4433;
pub const TIMEOUT: Duration = Duration::from_secs(120);
pub const REQUEST: &[u8] = b"ping\n";
pub const RESPONSE: &[u8] = b"pong\n";

// A supplied region must be selected independently on each machine; never
// treat a peer's choice of hosts, IP overrides or certificate pins as trusted.
pub fn region() -> Result<Option<Region>> {
    let mut args = std::env::args_os().skip(1);
    let Some(choice) = args.next() else {
        bail!("pass a trusted region JSON path or --public-map")
    };
    ensure!(args.next().is_none(), "expected a single relay choice");
    if choice == "--public-map" {
        return Ok(None);
    }
    let region: Region = serde_json::from_slice(&fs::read(choice)?)?;
    ensure!(
        !region.nodes.is_empty()
            && region
                .nodes
                .iter()
                .all(|n| !n.stun_only && !n.insecure_for_tests),
        "supply TLS relay nodes only"
    );
    Ok(Some(region))
}

// Use a fresh private directory on every platform (including Windows).
pub fn create(name: &str, bytes: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(name)
        .with_context(|| format!("creating {name} without overwriting an existing file"))?;
    file.write_all(bytes)?;
    Ok(())
}

pub async fn receive(stream: &mut Stream, expected: &[u8]) -> Result<()> {
    let mut data = Vec::with_capacity(expected.len() + 1);
    stream
        .take((expected.len() + 1) as u64)
        .read_to_end(&mut data)
        .await?;
    ensure!(data == expected, "unexpected stream contents or length");
    Ok(())
}

pub fn report(path: Option<Path>) -> Result<()> {
    let name = match path {
        Some(Path::Direct(_)) => "direct",
        Some(Path::Relay) => "relay",
        None => bail!("peer no longer registered"),
    };
    println!(
        "verified {} request bytes and {} response bytes; path={name}",
        REQUEST.len(),
        RESPONSE.len()
    );
    Ok(())
}
