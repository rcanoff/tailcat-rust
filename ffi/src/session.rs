use std::{
    collections::BTreeMap,
    sync::{Arc, LazyLock, Mutex, Weak},
    time::Duration,
};
use tailcat_rust::{Address, Client, ClientConfig, Error, Identity, PeerKey, Result};
use tokio::{
    runtime::{Builder, Handle, Runtime},
    sync::{OnceCell, Semaphore, watch},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

const MAX_SESSIONS: usize = 16;
const MAX_TUNNELS: usize = 8;
const MAX_STREAMS: usize = 16;

static RUNTIME: LazyLock<Result<Runtime>> = LazyLock::new(|| {
    // Reqwest uses the rustls default for map requests. Preserve any host choice.
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
    Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()
        .map_err(|_| Error::NetworkUnavailable)
});

pub(super) fn runtime() -> Result<&'static Runtime> {
    RUNTIME.as_ref().map_err(|&error| error)
}

#[derive(PartialEq, Eq)]
pub(super) struct Request {
    pub identity: Identity,
    pub address: Address,
    pub map: Option<String>,
}

pub(super) struct Session {
    request: Request,
    endpoint: OnceCell<Result<Client>>,
    changes: watch::Sender<()>,
    pub tunnels: Arc<Semaphore>,
    pub streams: Arc<Semaphore>,
}

// The relay routes to a node key, not to an invitation. A second registration
// for that key could evict the first even if the remote server is different.
type Registry = Mutex<BTreeMap<PeerKey, Weak<Session>>>;
static SESSIONS: Registry = Mutex::new(BTreeMap::new());

fn acquire(registry: &Registry, request: Request) -> Result<Arc<Session>> {
    let key = request.identity.public_key();
    let mut sessions = registry.lock().map_err(|_| Error::Closed)?;
    if let Some(existing) = sessions.get(&key).and_then(Weak::upgrade) {
        return if existing.request == request {
            Ok(existing)
        } else {
            Err(Error::InvalidKey)
        };
    }
    sessions.retain(|_, session| session.strong_count() != 0);
    if sessions.len() >= MAX_SESSIONS {
        return Err(Error::Capacity);
    }
    let session = Arc::new(Session {
        request,
        endpoint: OnceCell::new(),
        changes: watch::Sender::new(()),
        tunnels: Arc::new(Semaphore::new(MAX_TUNNELS)),
        streams: Arc::new(Semaphore::new(MAX_STREAMS)),
    });
    sessions.insert(key, Arc::downgrade(&session));
    Ok(session)
}

impl Session {
    pub fn client(&self) -> Result<&Client> {
        self.endpoint
            .get()
            .ok_or(Error::Closed)?
            .as_ref()
            .map_err(|&error| error)
    }

    async fn start(self: &Arc<Self>) -> Result<Client> {
        let mut config = ClientConfig::new(self.request.address.clone());
        config.identity = self.request.identity.clone();
        config.derp_map_url.clone_from(&self.request.map);
        config.block_local_probes = true;
        config.tcp_buffer_size = tailcat_rust::TcpBufferSize::KiB128;
        Client::connect(config).await
    }

    fn monitor(self: &Arc<Self>, mut changes: watch::Receiver<()>) {
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            while changes.changed().await.is_ok() {
                let Some(session) = weak.upgrade() else { break };
                if let Ok(client) = session.client() {
                    let _ = timeout(Duration::from_secs(5), client.network_changed()).await;
                }
            }
        });
    }
}

pub(super) fn connect(request: Request, token: &CancellationToken) -> Result<Option<Arc<Session>>> {
    if token.is_cancelled() {
        return Ok(None);
    }
    if Handle::try_current().is_ok() {
        return Err(Error::Capacity);
    }
    let session = acquire(&SESSIONS, request)?;
    // block_on polls its argument on the calling thread. Apple's dispatch
    // stacks are small, so poll discovery on a runtime worker, not Swift's queue.
    let runtime = runtime()?;
    let token = token.clone();
    let setup = runtime.spawn(async move {
        // Dropping get_or_init cancels the pending connect. If its owner
        // cancels, a waiting caller can take over with its own deadline.
        // Subscribe before discovery, but don't process a queued path change
        // until the endpoint has been installed in the cell.
        let mut changes = None;
        let pending = session.endpoint.get_or_init(|| {
            changes = Some(session.changes.subscribe());
            session.start()
        });
        tokio::select! {
            biased;
            () = token.cancelled() => Ok(None),
            result = timeout(Duration::from_secs(45), pending) => {
                result.map_err(|_| Error::TimedOut)?.as_ref().map_err(|&error| error)?;
                if let Some(changes) = changes {
                    session.monitor(changes);
                }
                Ok(Some(Arc::clone(&session)))
            }
        }
    });
    runtime.block_on(setup).map_err(|_| Error::Closed)?
}

pub(super) fn network_changed() {
    if let Ok(sessions) = SESSIONS.lock() {
        for session in sessions.values().filter_map(Weak::upgrade) {
            let _ = session.changes.send(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(identity: &Identity, map: Option<&str>) -> Request {
        Request {
            identity: identity.clone(),
            address: Address::parse(&crate::tests::fixture("region-id")).unwrap(),
            map: map.map(str::to_owned),
        }
    }

    #[test]
    fn cancellation_interrupts_an_in_flight_map_request() {
        let runtime = runtime().unwrap();
        let server = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let url = format!("http://{}/map", server.local_addr().unwrap());
        let pending = request(&Identity::generate(), Some(&url));
        let token = CancellationToken::new();
        std::thread::scope(|scope| {
            let worker = std::thread::Builder::new()
                .stack_size(512 * 1024)
                .spawn_scoped(scope, || connect(pending, &token))
                .unwrap();
            let accepted =
                runtime.block_on(async { timeout(Duration::from_secs(3), server.accept()).await });
            token.cancel();
            let (_stalled, _) = accepted.unwrap().unwrap();
            assert!(matches!(worker.join().unwrap(), Ok(None)));
        });
    }

    #[test]
    fn node_key_reservation_covers_pending_start_and_expires_with_last_owner() {
        let registry = Registry::default();
        let id = Identity::generate();
        let first = acquire(&registry, request(&id, None)).unwrap();
        let second = acquire(&registry, request(&id, None)).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        drop(first);
        let map = Some("https://relay.invalid/map");
        assert!(matches!(
            acquire(&registry, request(&id, map)),
            Err(Error::InvalidKey)
        ));
        drop(second);
        let _replacement = acquire(&registry, request(&id, map)).unwrap();
    }
}
