//! Endpoint lifecycle. Every call copies its arguments before it returns, then runs on Tokio.
use crate::{NativeIdentity, native_error, stream::NativeStream};
use napi::{
    Env, JsString,
    bindgen_prelude::{BufferSlice, PromiseRaw, ToNapiValue},
};
use napi_derive::napi;
use std::{
    future::{Ready, ready},
    ops::RangeInclusive,
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use tailcat_rust::{
    Address, Admission, Client, ClientConfig, Error, Listener, Node, PeerKey, Region, Server,
    ServerConfig, UdpMode,
};
use tokio::sync::{Mutex, RwLock};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

pub(crate) type Operation<'a, R> = Pin<Box<dyn Future<Output = Result<R, Error>> + Send + 'a>>;

/// A core handle that concurrent calls borrow and `close` consumes.
pub(crate) struct Shared<T> {
    closing: CancellationToken,
    inner: RwLock<Option<T>>,
}

impl<T: Send + Sync + 'static> Shared<T> {
    pub(crate) fn new(inner: T) -> Arc<Self> {
        Arc::new(Self {
            closing: CancellationToken::new(),
            inner: RwLock::new(Some(inner)),
        })
    }

    /// Runs an operation until it finishes or the handle starts to close.
    pub(crate) async fn run<A, R>(
        &self,
        argument: A,
        operation: impl for<'a> FnOnce(&'a T, A) -> Operation<'a, R>,
    ) -> Result<R, Error> {
        let work = async {
            let inner = self.inner.read().await;
            operation(inner.as_ref().ok_or(Error::Closed)?, argument).await
        };
        let result = self.closing.run_until_cancelled(work).await;
        result.unwrap_or(Err(Error::Closed))
    }

    /// Reads the handle without waiting. Only `close` takes the write lock, so a held lock
    /// means that the handle is closing.
    pub(crate) fn read<R>(&self, read: impl FnOnce(&T) -> R) -> Result<R, Error> {
        if self.closing.is_cancelled() {
            return Err(Error::Closed);
        }
        let inner = self.inner.try_read().map_err(|_| Error::Closed)?;
        inner.as_ref().map(read).ok_or(Error::Closed)
    }

    /// Ends pending calls and refuses new ones before it returns. The future then takes
    /// ownership, so later callers wait for the first shutdown to finish.
    pub(crate) fn close<F: Future<Output = Result<(), Error>> + Send>(
        self: Arc<Self>,
        shutdown: impl FnOnce(T) -> F + Send,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        self.closing.cancel();
        async move {
            match self.inner.write().await.take() {
                Some(inner) => shutdown(inner).await,
                None => Ok(()),
            }
        }
    }

    fn call<'env, A: Send + 'static, R: ToNapiValue + Send + 'static>(
        self: &Arc<Self>,
        env: &'env Env,
        argument: napi::Result<A>,
        operation: impl for<'a> FnOnce(&'a T, A) -> Operation<'a, R> + Send + 'static,
    ) -> napi::Result<PromiseRaw<'env, R>> {
        let shared = self.clone();
        env.spawn_future(async move {
            let result = shared.run(argument?, operation).await;
            result.map_err(native_error)
        })
    }
}

/// Cancels the startup, dial or accept call it was passed to.
#[napi]
#[derive(Default)]
pub struct NativeCancel(CancellationToken);

#[napi]
impl NativeCancel {
    #[napi(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    #[napi]
    pub fn cancel(&self) {
        self.0.cancel();
    }
}

/// Runs a future that opens a handle unless it was cancelled first.
fn start<'env, T: Send + 'static, N: ToNapiValue + 'static>(
    env: &'env Env,
    cancel: &NativeCancel,
    startup: impl Future<Output = Result<T, Error>> + Send + 'static,
    wrap: fn(T) -> N,
) -> napi::Result<PromiseRaw<'env, N>> {
    let aborted = || napi::Error::from_reason("Aborted");
    let cancel = cancel.0.clone();
    let delivery = cancel.clone();
    env.spawn_future_with_callback(
        async move {
            let result = cancel.run_until_cancelled(startup).await;
            result.ok_or_else(aborted)?.map_err(native_error)
        },
        // This runs on the JavaScript thread, so an earlier cancel() always wins, and the
        // handle that finished opening is dropped.
        move |_, handle| {
            if delivery.is_cancelled() {
                Err(aborted())
            } else {
                Ok(wrap(handle))
            }
        },
    )
}

#[napi]
pub fn start_server<'env>(
    env: &'env Env,
    identity: Option<&NativeIdentity>,
    region: Option<String>,
    disable_udp: bool,
    any: bool,
    cancel: &NativeCancel,
) -> napi::Result<PromiseRaw<'env, NativeServer>> {
    let mut config = ServerConfig {
        key: identity.map(|identity| identity.0.clone()),
        admission: if any {
            Admission::Any
        } else {
            Admission::default()
        },
        udp: udp_mode(disable_udp),
        ..Default::default()
    };
    let startup = async move {
        config.region = region.as_deref().map(parse_region).transpose()?;
        Server::start(config).await
    };
    start(env, cancel, startup, |server| NativeServer {
        public_key: server.public_key(),
        server: Shared::new(server),
    })
}

#[napi]
pub fn connect_client<'env>(
    env: &'env Env,
    invitation: String,
    identity: Option<&NativeIdentity>,
    region: Option<String>,
    disable_udp: bool,
    cancel: &NativeCancel,
) -> napi::Result<PromiseRaw<'env, NativeClient>> {
    let invitation = Zeroizing::new(invitation);
    let identity = identity.map(|identity| identity.0.clone());
    let startup = async move {
        let mut config = approve(Address::parse(&invitation)?, region.as_deref())?;
        config.udp = udp_mode(disable_udp);
        if let Some(identity) = identity {
            config.identity = identity;
        }
        Client::connect(config).await
    };
    start(env, cancel, startup, |client| NativeClient {
        public_key: client.public_key(),
        client: Shared::new(client),
    })
}

/// Dropping it without `close` also stops the server.
#[napi]
pub struct NativeServer {
    server: Arc<Shared<Server>>,
    public_key: PeerKey,
}

#[napi]
impl NativeServer {
    #[napi]
    pub fn public_key<'env>(&self, env: &'env Env) -> napi::Result<BufferSlice<'env>> {
        BufferSlice::copy_from(env, self.public_key.to_bytes())
    }

    /// The invitation is secret. The native temporaries are wiped.
    #[napi]
    pub fn address<'env>(&self, env: &'env Env) -> napi::Result<JsString<'env>> {
        let invitation = self.server.read(|server| server.address().encode());
        let invitation = Zeroizing::new(invitation.map_err(native_error)?);
        env.create_string(invitation.as_str())
    }

    #[napi]
    pub fn allow<'env>(&self, env: &'env Env, key: &[u8]) -> napi::Result<PromiseRaw<'env, ()>> {
        self.server.call(env, peer_key(key), |server, peer| {
            Box::pin(server.allow(peer))
        })
    }

    #[napi]
    pub fn revoke<'env>(&self, env: &'env Env, key: &[u8]) -> napi::Result<PromiseRaw<'env, ()>> {
        self.server.call(env, peer_key(key), |server, peer| {
            Box::pin(server.revoke(peer))
        })
    }

    #[napi]
    pub fn listen<'env>(
        &self,
        env: &'env Env,
        number: f64,
    ) -> napi::Result<PromiseRaw<'env, NativeListener>> {
        let port = port(number).map_err(native_error);
        self.server.call(env, port, |server, port| {
            Box::pin(async move {
                let listener = server.listen(port).await?;
                Ok(NativeListener {
                    port: listener.port(),
                    listener: Shared::new(Mutex::new(listener)),
                })
            })
        })
    }

    #[napi]
    pub fn drain<'env>(&self, env: &'env Env, ms: f64) -> napi::Result<PromiseRaw<'env, ()>> {
        self.server.call(env, timeout(ms), |server, limit| {
            Box::pin(server.drain_tcp(limit))
        })
    }

    #[napi]
    pub fn network_changed<'env>(&self, env: &'env Env) -> napi::Result<PromiseRaw<'env, ()>> {
        self.server
            .call(env, Ok(()), |server, ()| Box::pin(server.network_changed()))
    }

    #[napi]
    pub fn close<'env>(&self, env: &'env Env) -> napi::Result<PromiseRaw<'env, ()>> {
        settle(env, self.server.clone().close(Server::close))
    }
}

/// Dropping it without `close` also stops the client.
#[napi]
pub struct NativeClient {
    client: Arc<Shared<Client>>,
    public_key: PeerKey,
}

#[napi]
impl NativeClient {
    #[napi]
    pub fn public_key<'env>(&self, env: &'env Env) -> napi::Result<BufferSlice<'env>> {
        BufferSlice::copy_from(env, self.public_key.to_bytes())
    }

    #[napi]
    pub fn dial<'env>(
        &self,
        env: &'env Env,
        number: f64,
        cancel: &NativeCancel,
    ) -> napi::Result<PromiseRaw<'env, NativeStream>> {
        let (client, port) = (self.client.clone(), port(number));
        let dial = async move {
            let dial = client.run(port?, |client, port| Box::pin(client.dial(port)));
            dial.await
        };
        start(env, cancel, dial, NativeStream::new)
    }

    #[napi]
    pub fn drain<'env>(&self, env: &'env Env, ms: f64) -> napi::Result<PromiseRaw<'env, ()>> {
        self.client.call(env, timeout(ms), |client, limit| {
            Box::pin(client.drain_tcp(limit))
        })
    }

    #[napi]
    pub fn network_changed<'env>(&self, env: &'env Env) -> napi::Result<PromiseRaw<'env, ()>> {
        self.client
            .call(env, Ok(()), |client, ()| Box::pin(client.network_changed()))
    }

    #[napi]
    pub fn close<'env>(&self, env: &'env Env) -> napi::Result<PromiseRaw<'env, ()>> {
        settle(env, self.client.clone().close(Client::close))
    }
}

/// A claimed port. Dropping it without `close` also releases the port.
#[napi]
pub struct NativeListener {
    listener: Arc<Shared<Mutex<Listener>>>,
    port: u16,
}

#[napi]
impl NativeListener {
    #[napi]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Waits for the next stream. A second call is refused while one is pending.
    #[napi]
    pub fn accept<'env>(
        &self,
        env: &'env Env,
        cancel: &NativeCancel,
    ) -> napi::Result<PromiseRaw<'env, NativeStream>> {
        let listener = self.listener.clone();
        let accept = async move {
            let accept = listener.run((), |listener, ()| {
                Box::pin(async move {
                    let mut listener = listener.try_lock().map_err(|_| Error::Capacity)?;
                    listener.accept().await
                })
            });
            accept.await
        };
        start(env, cancel, accept, NativeStream::new)
    }

    /// Streams that were already accepted stay open.
    #[napi]
    pub fn close<'env>(&self, env: &'env Env) -> napi::Result<PromiseRaw<'env, ()>> {
        settle(env, self.listener.clone().close(release))
    }
}

/// The shutdown step of a handle that only needs to be dropped.
pub(crate) fn release<T>(handle: T) -> Ready<Result<(), Error>> {
    drop(handle);
    ready(Ok(()))
}

pub(crate) fn settle<'env>(
    env: &'env Env,
    shutdown: impl Future<Output = Result<(), Error>> + Send + 'static,
) -> napi::Result<PromiseRaw<'env, ()>> {
    env.spawn_future(async move { shutdown.await.map_err(native_error) })
}

fn udp_mode(disabled: bool) -> UdpMode {
    if disabled {
        UdpMode::Disabled
    } else {
        UdpMode::Auto
    }
}

fn parse_region(json: &str) -> Result<Region, Error> {
    serde_json::from_str(json).map_err(|_| Error::InvalidRegion)
}

/// What a client may contact, in dial order. Labels and STUN-only nodes are not part of an
/// invitation. Naming every field makes a new one a compile error instead of a silent gap.
fn relays(region: &Region) -> impl Iterator<Item = ([&str; 4], [i32; 2], bool)> {
    let port = |port, default| if port == 0 { default } else { port };
    region.nodes.iter().filter_map(move |node| {
        let Node {
            name: _,
            region_id: _,
            host_name,
            cert_name,
            ipv4,
            ipv6,
            stun_port,
            derp_port,
            insecure_for_tests,
            stun_only,
        } = node;
        (!stun_only).then_some((
            [host_name, cert_name, ipv4, ipv6].map(String::as_str),
            [port(*derp_port, 443), port(*stun_port, 3478)],
            *insecure_for_tests,
        ))
    })
}

/// Approves embedded relays only if the caller named the same ones. Parsing has validated the
/// embedded region, so a match also proves that the caller's relays are valid.
fn approve(address: Address, region: Option<&str>) -> Result<ClientConfig, Error> {
    let trusted = region.map(parse_region).transpose()?;
    match (address.embedded_region(), &trusted) {
        (None, None) => Ok(ClientConfig::new(address)),
        (Some(embedded), Some(trusted)) if relays(embedded).eq(relays(trusted)) => {
            Ok(ClientConfig::new(address).approve_embedded())
        }
        _ => Err(Error::UnapprovedRelay),
    }
}

fn peer_key(bytes: &[u8]) -> napi::Result<PeerKey> {
    let key = bytes.try_into().map_err(|_| Error::InvalidKey);
    key.and_then(PeerKey::from_bytes).map_err(native_error)
}

/// Node-API wraps a number that does not fit an integer type, so calls take f64 instead.
fn integer(number: f64, range: RangeInclusive<f64>) -> Option<u32> {
    (number.fract() == 0.0 && range.contains(&number)).then_some(number as u32)
}

fn timeout(ms: f64) -> napi::Result<Duration> {
    integer(ms, 1.0..=f64::from(i32::MAX))
        .map(|ms| Duration::from_millis(ms.into()))
        .ok_or_else(|| napi::Error::from_reason("InvalidTimeout"))
}

fn port(number: f64) -> Result<u16, Error> {
    integer(number, 0.0..=f64::from(u16::MAX))
        .map(|port| port as u16)
        .ok_or(Error::InvalidPort)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::{
        future::pending,
        pin::pin,
        task::{Context, Poll, Waker},
    };
    use tokio::sync::oneshot;

    fn invitation(name: &str) -> Address {
        let fixtures: Vec<Value> =
            serde_json::from_str(include_str!("../../interop/fixtures/addresses.json")).unwrap();
        let fixture = fixtures.iter().find(|f| f["Name"] == name).unwrap();
        Address::parse(fixture["Go"].as_str().unwrap()).unwrap()
    }

    /// The relay in the `embedded` fixture, with changes.
    fn relay(changes: Value) -> Value {
        let mut node = json!({
            "Name": "label", "RegionID": 900, "HostName": "relay.invalid",
            "IPv4": "127.0.0.1", "IPv6": "none", "STUNPort": -1, "DERPPort": 8443,
        });
        let changes = changes.as_object().unwrap().clone();
        node.as_object_mut().unwrap().extend(changes);
        node
    }

    #[test]
    fn embedded_relays_need_an_exact_independent_match() {
        let decide = |name, nodes: Value| {
            let region = json!({ "RegionID": 900, "Nodes": nodes }).to_string();
            approve(invitation(name), Some(&region)).err()
        };
        let same = relay(json!({}));
        let stun = json!({ "HostName": "stun.invalid", "STUNOnly": true });
        assert_eq!(decide("embedded", json!([stun, same])), None);
        for nodes in [
            json!([]),
            json!([same, same]),
            json!([relay(json!({ "HostName": "other.invalid" }))]),
            json!([relay(
                json!({ "CertName": format!("sha256-raw:{}", "00".repeat(32)) })
            )]),
            json!([relay(json!({ "IPv4": "127.0.0.2" }))]),
            json!([relay(json!({ "IPv6": "::1" }))]),
            json!([relay(json!({ "DERPPort": 443 }))]),
            json!([relay(json!({ "STUNPort": 0 }))]),
            json!([relay(json!({ "InsecureForTests": true }))]),
            json!([relay(json!({ "STUNOnly": true }))]),
        ] {
            let refused = decide("embedded", nodes.clone());
            assert_eq!(refused, Some(Error::UnapprovedRelay), "{nodes}");
        }
        let missing = approve(invitation("embedded"), None).err();
        assert_eq!(missing, Some(Error::UnapprovedRelay));
        let malformed = approve(invitation("embedded"), Some("{")).err();
        assert_eq!(malformed, Some(Error::InvalidRegion));
        // A map must not stand in for the relays the caller named.
        let substituted = decide("region-id", json!([same]));
        assert_eq!(substituted, Some(Error::UnapprovedRelay));
        assert!(approve(invitation("region-id"), None).is_ok());
    }

    #[test]
    fn relay_comparison_expands_default_ports_and_keeps_order() {
        let same = |a: Value, b: Value| {
            let [a, b] =
                [a, b].map(|nodes| parse_region(&json!({ "Nodes": nodes }).to_string()).unwrap());
            relays(&a).eq(relays(&b))
        };
        let (a, b) = (json!({ "HostName": "a" }), json!({ "HostName": "b" }));
        let explicit = json!({ "HostName": "a", "DERPPort": 443, "STUNPort": 3478 });
        assert!(same(json!([a]), json!([explicit])));
        assert!(!same(json!([a, b]), json!([b, a])));
    }

    #[test]
    fn numbers_are_refused_instead_of_wrapped() {
        for ms in [0.0, -1.0, 1.5, 2_147_483_648.0, f64::NAN, f64::INFINITY] {
            assert_eq!(timeout(ms).unwrap_err().reason, "InvalidTimeout", "{ms}");
        }
        let longest = Duration::from_millis(2_147_483_647);
        assert_eq!(timeout(2_147_483_647.0).unwrap(), longest);
        for number in [-1.0, 0.5, 65536.0, f64::NAN] {
            assert_eq!(port(number), Err(Error::InvalidPort), "{number}");
        }
        assert_eq!([0.0, 65535.0].map(port), [Ok(0), Ok(65535)]);
    }

    fn poll<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
        future.poll(&mut Context::from_waker(Waker::noop()))
    }

    #[test]
    fn close_ends_pending_calls_and_every_caller_waits_for_shutdown() {
        let shared = Shared::new(());
        let mut call = pin!(shared.run((), |(), ()| -> Operation<'_, ()> { Box::pin(pending()) }));
        assert!(poll(call.as_mut()).is_pending());
        assert_eq!(shared.read(|()| ()), Ok(()));

        let (finish, finished) = oneshot::channel();
        let mut first = pin!(shared.clone().close(|()| async {
            finished.await.unwrap();
            Err(Error::NetworkUnavailable)
        }));
        assert_eq!(shared.read(|()| ()), Err(Error::Closed), "before shutdown");
        let mut second = pin!(shared.clone().close(|()| ready(Ok(()))));
        assert!(poll(first.as_mut()).is_pending(), "a call is still pending");
        assert_eq!(poll(call), Poll::Ready(Err(Error::Closed)));

        assert!(poll(first.as_mut()).is_pending());
        assert!(poll(second.as_mut()).is_pending());
        assert_eq!(shared.read(|()| ()), Err(Error::Closed), "during shutdown");
        finish.send(()).unwrap();
        assert_eq!(poll(first), Poll::Ready(Err(Error::NetworkUnavailable)));
        assert_eq!(poll(second), Poll::Ready(Ok(())));

        assert_eq!(shared.read(|()| ()), Err(Error::Closed), "after shutdown");
        let late = pin!(shared.run((), |(), ()| Box::pin(ready(Ok(())))));
        assert_eq!(poll(late), Poll::Ready(Err(Error::Closed)));
    }
}
