use crate::session::{Session, runtime};
use std::{net::Ipv4Addr, sync::Arc, time::Duration};
use tailcat_rust::{Error, Result};
use tokio::{io::copy_bidirectional, net::TcpListener, task::JoinSet, time::sleep};
use tokio_util::task::AbortOnDropHandle;

pub(super) struct Listener {
    pub port: u16,
    _task: AbortOnDropHandle<()>,
}

impl Listener {
    pub fn bind(session: &Arc<Session>, remote: u16) -> Result<Self> {
        if remote == 0 {
            return Err(Error::InvalidPort);
        }
        let slot = Arc::clone(&session.tunnels)
            .try_acquire_owned()
            .map_err(|_| Error::Capacity)?;
        let socket = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|_| Error::NetworkUnavailable)?;
        socket
            .set_nonblocking(true)
            .map_err(|_| Error::NetworkUnavailable)?;
        let port = socket
            .local_addr()
            .map_err(|_| Error::NetworkUnavailable)?
            .port();
        let runtime = runtime()?;
        let _guard = runtime.enter();
        let listener = TcpListener::from_std(socket).map_err(|_| Error::NetworkUnavailable)?;
        let session = Arc::clone(session);
        let task = runtime.spawn(async move {
            let _slot = slot;
            accept(listener, session, remote).await;
        });
        Ok(Self {
            port,
            _task: AbortOnDropHandle::new(task),
        })
    }
}

async fn accept(listener: TcpListener, session: Arc<Session>, remote: u16) {
    // Dropping the set aborts dials and established copies along with the listener.
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = streams.join_next(), if !streams.is_empty() => (),
            accepted = listener.accept() => {
                let Ok((mut local, _)) = accepted else {
                    sleep(Duration::from_millis(100)).await;
                    continue;
                };
                let Ok(slot) = Arc::clone(&session.streams).try_acquire_owned() else {
                    continue;
                };
                let session = Arc::clone(&session);
                streams.spawn(async move {
                    let _slot = slot;
                    let Ok(client) = session.client() else { return };
                    if let Ok(mut stream) = client.dial(remote).await {
                        let _ = copy_bidirectional(&mut local, &mut stream).await;
                    }
                });
            }
        }
    }
}
