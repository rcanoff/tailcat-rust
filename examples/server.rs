mod common;
use anyhow::{Context, Result, ensure};
use common::{PORT, REQUEST, RESPONSE, TIMEOUT};
use std::{fs, time::Duration};
use tailcat_rust::{Admission, PeerKey, Server, ServerConfig};
use tokio::{io::AsyncWriteExt, time::timeout};

fn main() -> Result<()> {
    let region = common::region()?;
    let key = PeerKey::from_bytes(
        fs::read("client.pub")?
            .as_slice()
            .try_into()
            .context("expected a 32-byte public key")?,
    )?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let server = runtime.block_on(Server::start(ServerConfig {
        region,
        admission: Admission::Only([key].into()),
        ..Default::default()
    }))?;
    let mut listener = runtime.block_on(server.listen(PORT))?;
    common::create("invitation.tc", server.address().encode().as_bytes())?;
    println!("Send invitation.tc privately to the authorized client. Listening for two minutes.");
    runtime.block_on(async {
        timeout(TIMEOUT, async {
            let mut stream = listener.accept().await?;
            ensure!(stream.peer_key() == key, "unexpected client identity");
            common::receive(&mut stream, REQUEST).await?;
            stream.write_all(RESPONSE).await?;
            stream.shutdown().await?;
            server.drain_tcp(Duration::from_secs(5)).await?;
            let path = server.path(key);
            server.close().await?;
            common::report(path)
        })
        .await?
    })
}
