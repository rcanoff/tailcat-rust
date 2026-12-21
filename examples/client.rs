mod common;
use anyhow::{Result, ensure};
use common::{PORT, REQUEST, RESPONSE, TIMEOUT};
use std::{fs, io, time::Duration};
use tailcat_rust::{Address, Client, ClientConfig, Identity};
use tokio::{io::AsyncWriteExt, time::timeout};

fn main() -> Result<()> {
    let trusted = common::region()?;
    let identity = Identity::generate();
    common::create("client.pub", &identity.public_key().to_bytes())?;
    println!(
        "Share client.pub with the server. Press Enter after receiving invitation.tc securely."
    );
    ensure!(
        io::stdin().read_line(&mut String::new())? > 0,
        "input closed before invitation"
    );
    let address = Address::parse(fs::read_to_string("invitation.tc")?.trim())?;
    // Classic addresses omit display names and region IDs. Check every field
    // used for network access against an independently supplied region.
    match (address.embedded_region(), trusted.as_ref()) {
        (None, None) => {}
        (Some(received), Some(expected)) => {
            ensure!(
                received.nodes.len() == expected.nodes.len(),
                "unexpected relay count"
            );
            for (a, b) in received.nodes.iter().zip(&expected.nodes) {
                ensure!(
                    a.host_name == b.host_name
                        && a.cert_name == b.cert_name
                        && a.ipv4 == b.ipv4
                        && a.ipv6 == b.ipv6
                        && a.derp_port == b.derp_port
                        && a.stun_port == b.stun_port
                        && !a.stun_only
                        && !a.insecure_for_tests,
                    "unapproved relay destination"
                );
            }
        }
        _ => anyhow::bail!("invitation does not match relay policy"),
    }
    let mut config = ClientConfig::new(address);
    if trusted.is_some() {
        config = config.approve_embedded();
    }
    config.identity = identity;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            timeout(TIMEOUT, async {
                let client = Client::connect(config).await?;
                let mut stream = client.dial(PORT).await?;
                stream.write_all(REQUEST).await?;
                stream.shutdown().await?;
                common::receive(&mut stream, RESPONSE).await?;
                client.drain_tcp(Duration::from_secs(5)).await?;
                let path = client.path(stream.peer_key());
                client.close().await?;
                common::report(path)
            })
            .await?
        })
}
