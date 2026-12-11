//! Publish and resolve address records over authenticated iroh connections.
//!
//! Each connection is reused, with one unary RPC per bidirectional stream.
//! Requests and responses use the irpc-compatible framing in [`crate::protocol`].
//! Any peer may forward a signed record. Clients verify signatures and requested
//! identities. Larger future address envelopes require a new protocol version.

use std::{
    collections::BTreeSet,
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayUrl, SecretKey,
    address_lookup::{
        AddrFilter, AddressLookup, AddressLookupBuilder, AddressLookupBuilderError, EndpointData,
        EndpointInfo, Error, Item,
    },
    endpoint::{ConnectOptions, Connection, QuicTransportConfig},
};
use iroh_dns::pkarr::SignedPacket;
use n0_error::{Result, StdResultExt};
use n0_future::{
    MergeBounded, StreamExt,
    boxed::BoxStream,
    task::{self, AbortOnDropHandle},
};
use n0_watcher::{Watchable, Watcher as _};
use tracing::warn;

use crate::protocol::{ALPN, MAX_RESPONSE_SIZE, REQUEST_TIMEOUT, Request, Response};

const SLOW_REQUEST_THRESHOLD: Duration = Duration::from_secs(2);

/// Publishes and resolves through one selected frontend of a shared backend.
///
/// Connection attempts race; the first successful handshake wins. Only that
/// connection is retained and reused. Independent backends should use separate
/// instances of this service. Responses taking at least two seconds retire the
/// connection after returning the result. Home-relay changes are published over
/// the existing connection before retiring it for the next request.
///
/// All configured server IDs are excluded from lookup to prevent recursion,
/// including when a server's supplied addresses fail. No production servers are
/// assumed. Relay hostnames may still require ordinary DNS resolution.
/// Publication defaults to relay addresses only; use the builder's address filter
/// to publish direct addresses. Updates are coalesced and periodically refreshed.
#[derive(Debug)]
pub struct IrohAddressLookup {
    client: Client,
    excluded: BTreeSet<EndpointId>,
    updates: Watchable<Option<Publication>>,
    filter: AddrFilter,
    _publisher: AbortOnDropHandle<()>,
}

/// Builder for [`IrohAddressLookup`].
#[derive(Debug, Clone)]
pub struct IrohAddressLookupBuilder {
    servers: Vec<EndpointAddr>,
    excluded: BTreeSet<EndpointId>,
    filter: AddrFilter,
    ttl: u32,
    republish_interval: Duration,
}

impl IrohAddressLookup {
    /// Configures bootstrap endpoints with out-of-band direct or relay addresses.
    pub fn builder(servers: impl IntoIterator<Item = EndpointAddr>) -> IrohAddressLookupBuilder {
        let servers: Vec<_> = servers.into_iter().collect();
        let excluded = servers.iter().map(|addr| addr.id).collect();
        IrohAddressLookupBuilder {
            servers,
            excluded,
            filter: AddrFilter::relay_only(),
            ttl: 30,
            republish_interval: Duration::from_secs(300),
        }
    }
}

impl IrohAddressLookupBuilder {
    /// Excludes additional infrastructure IDs, e.g. servers used by another
    /// instance of this service on the same endpoint.
    pub fn exclude(mut self, ids: impl IntoIterator<Item = EndpointId>) -> Self {
        self.excluded.extend(ids);
        self
    }

    /// Selects addresses to publish. The default publishes relay addresses only.
    pub fn addr_filter(mut self, filter: AddrFilter) -> Self {
        self.filter = filter;
        self
    }

    /// Sets the DNS TTL of published records (default: 30 seconds).
    pub fn ttl(mut self, ttl: u32) -> Self {
        self.ttl = ttl;
        self
    }

    /// Sets the refresh interval (default: five minutes). Must be nonzero.
    pub fn republish_interval(mut self, interval: Duration) -> Self {
        self.republish_interval = interval;
        self
    }
}

impl AddressLookupBuilder for IrohAddressLookupBuilder {
    fn into_address_lookup(
        self,
        endpoint: &Endpoint,
    ) -> std::result::Result<impl AddressLookup, AddressLookupBuilderError> {
        if self.servers.is_empty()
            || self.servers.iter().any(EndpointAddr::is_empty)
            || self.republish_interval.is_zero()
        {
            return Err(AddressLookupBuilderError::from_err(
                "iroh",
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "lookup servers require transport addresses and a nonzero refresh interval",
                ),
            ));
        }
        let client = Client::new(endpoint, self.servers)
            .map_err(|err| AddressLookupBuilderError::from_err("iroh", err))?;
        let updates = Watchable::default();
        let publisher = Publisher {
            client: client.clone(),
            secret_key: endpoint.secret_key().clone(),
            watcher: updates.watch(),
            ttl: self.ttl,
            interval: self.republish_interval,
        };
        Ok(IrohAddressLookup {
            client,
            excluded: self.excluded,
            updates,
            filter: self.filter,
            _publisher: AbortOnDropHandle::new(task::spawn(publisher.run())),
        })
    }
}

impl AddressLookup for IrohAddressLookup {
    fn publish(&self, data: &EndpointData) {
        // A watch channel keeps only the latest update, even during an outage.
        self.updates
            .set(Some(Publication {
                data: data.apply_filter(&self.filter).into_owned(),
                // Track relay changes even when the publication filter excludes relays.
                home_relays: data.relay_urls().cloned().collect(),
            }))
            .ok();
    }

    fn resolve(&self, id: EndpointId) -> Option<BoxStream<std::result::Result<Item, Error>>> {
        if self.excluded.contains(&id) {
            return None;
        }
        let client = self.client.clone();
        let stream = n0_future::stream::once_future(async move {
            match client.lookup(id).await {
                Ok(Some(packet)) => EndpointInfo::from_pkarr_signed_packet(&packet)
                    .map(|info| {
                        Some(Item::new(
                            info,
                            "iroh",
                            Some(packet.timestamp().as_micros()),
                        ))
                    })
                    .map_err(|err| Error::from_err_any("iroh", err)),
                Ok(None) => Ok(None),
                Err(err) => Err(Error::from_err_any("iroh", err)),
            }
        })
        .filter_map(|result| match result {
            Ok(Some(item)) => Some(Ok(item)),
            Ok(None) => None,
            Err(err) => Some(Err(err)),
        });
        Some(Box::pin(stream))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Publication {
    data: EndpointData,
    home_relays: BTreeSet<RelayUrl>,
}

struct Publisher {
    client: Client,
    secret_key: SecretKey,
    watcher: n0_watcher::Direct<Option<Publication>>,
    ttl: u32,
    interval: Duration,
}

impl Publisher {
    async fn run(mut self) {
        let mut failures = 0u64;
        let mut previous_relays = None;
        loop {
            let mut delay = self.interval;
            if let Some(publication) = self.watcher.get() {
                let relay_changed = previous_relays
                    .as_ref()
                    .is_some_and(|previous| previous != &publication.home_relays);
                previous_relays = Some(publication.home_relays);
                let endpoint = self.client.inner.endpoint.clone();
                if endpoint.is_closed() {
                    break;
                }
                let result = async {
                    let info = EndpointInfo::from_parts(self.secret_key.public(), publication.data);
                    let packet = info.to_pkarr_signed_packet(&self.secret_key, self.ttl)?;
                    self.client
                        .publish_with_redial(&packet, relay_changed)
                        .await?;
                    Ok::<_, n0_error::AnyError>(())
                };
                let result = tokio::select! {
                    _ = endpoint.closed() => break,
                    result = result => result,
                };
                match result {
                    Ok(()) => failures = 0,
                    Err(err) => {
                        failures = (failures + 1).min(60);
                        delay = Duration::from_secs(failures);
                        warn!(%err, ?delay, "iroh address publication failed; retrying");
                    }
                }
                // Release this request's endpoint handle before sleeping.
                drop(endpoint);
            }
            let connection = self.client.inner.session.lock().await.connection.clone();
            tokio::select! {
                update = self.watcher.updated() => if update.is_err() { break; },
                _ = n0_future::time::sleep(delay) => {},
                _ = async {
                    match connection {
                        Some(conn) => { conn.closed().await; }
                        None => std::future::pending().await,
                    }
                } => {},
            }
        }
    }
}

/// A reusable client for one backend, optionally with several regional frontends.
///
/// Connection attempts race, retaining only the first successful handshake.
/// Requests share one connection and are serialized. Failed connections are closed;
/// the next attempt prefers another frontend. Dropping the last client closes the
/// connection. Call [`Endpoint::close`] to shut down the owning endpoint; closing
/// it removes its lookup services and breaks the ownership cycle.
#[derive(Debug, Clone)]
pub(crate) struct Client {
    inner: Arc<ClientInner>,
}

#[derive(Debug)]
struct ClientInner {
    endpoint: Endpoint,
    servers: Vec<EndpointAddr>,
    session: tokio::sync::Mutex<Session>,
}

#[derive(Debug, Default)]
struct Session {
    connection: Option<Connection>,
    failed: Option<EndpointId>,
}

impl Drop for ClientInner {
    fn drop(&mut self) {
        if let Some(conn) = self.session.get_mut().connection.take() {
            conn.close(0u32.into(), b"client dropped");
        }
    }
}

impl Client {
    /// Creates a client from explicitly addressed frontends of a single backend.
    ///
    /// All server IDs must be excluded from any endpoint-based lookup services on
    /// this endpoint. [`IrohAddressLookup`] does this automatically.
    pub(crate) fn new(
        endpoint: &Endpoint,
        servers: impl IntoIterator<Item = EndpointAddr>,
    ) -> io::Result<Self> {
        let servers: Vec<_> = servers.into_iter().collect();
        if servers.is_empty() || servers.iter().any(EndpointAddr::is_empty) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "servers require transport addresses",
            ));
        }
        Ok(Self {
            inner: Arc::new(ClientInner {
                endpoint: endpoint.clone(),
                servers,
                session: tokio::sync::Mutex::new(Session::default()),
            }),
        })
    }

    /// Resolves a record, verifying its signature and requested identity.
    pub(crate) async fn lookup(&self, id: EndpointId) -> Result<Option<SignedPacket>> {
        let request = Request::Resolve(id).encode();
        self.request(&request, false, |bytes| match Response::decode(bytes)? {
            Response::Missing => Ok(None),
            Response::Record(packet) if packet.public_key() == id => Ok(Some(packet)),
            Response::Unavailable => Err(io::Error::other("lookup backend unavailable").into()),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid lookup response or identity mismatch",
            )
            .into()),
        })
        .await
    }

    /// Publishes a signed record, including records signed by another endpoint.
    ///
    /// An acknowledgement means the store accepted the request; an existing newer
    /// record is retained. The server verifies the record signature.
    pub(crate) async fn publish(&self, packet: &SignedPacket) -> Result<()> {
        self.publish_with_redial(packet, false).await
    }

    async fn publish_with_redial(&self, packet: &SignedPacket, redial_after: bool) -> Result<()> {
        let request = Request::Publish(packet.clone().into()).encode();
        self.request(&request, redial_after, |bytes| {
            if !matches!(Response::decode(bytes)?, Response::Published) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid publication response",
                )
                .into());
            }
            Ok(())
        })
        .await
    }

    async fn request<T>(
        &self,
        request: &[u8],
        redial_after: bool,
        decode: impl Fn(&[u8]) -> Result<T>,
    ) -> Result<T> {
        // Bound time queued behind another request as well as network time.
        let mut session = n0_future::time::timeout(REQUEST_TIMEOUT, self.inner.session.lock())
            .await
            .anyerr()?;
        let mut started = None;
        let result = n0_future::time::timeout(REQUEST_TIMEOUT, async {
            if let Some(conn) = &session.connection
                && conn.close_reason().is_some()
            {
                session.failed = Some(conn.remote_id());
                session.connection = None;
            }
            if session.connection.is_none() {
                session.connection = Some(self.connect(session.failed).await?);
            }
            let conn = session.connection.as_ref().expect("connected");
            // Measure the RPC itself, excluding queueing and connection setup.
            started = Some(Instant::now());
            let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
            send.write_all(request).await.anyerr()?;
            send.finish().anyerr()?;
            let bytes = recv.read_to_end(MAX_RESPONSE_SIZE).await.anyerr()?;
            if bytes == Response::Unavailable.encode() {
                return Err(io::Error::other("lookup service unavailable").into());
            }
            decode(&bytes)
        })
        .await
        .anyerr()
        .and_then(|result| result);
        let slow = started.is_some_and(|started| started.elapsed() >= SLOW_REQUEST_THRESHOLD);
        if (result.is_err() || slow || redial_after)
            && let Some(conn) = session.connection.take()
        {
            // A relay change calls for a fresh race, without penalizing a healthy
            // frontend. Errors and slow responses give alternatives a head start.
            session.failed = (result.is_err() || slow).then(|| conn.remote_id());
            conn.close(0u32.into(), b"reselect frontend");
        }
        result
    }

    async fn connect(&self, failed: Option<EndpointId>) -> Result<Connection> {
        let endpoint = self.inner.endpoint.clone();
        let transport = QuicTransportConfig::builder()
            .max_concurrent_bidi_streams(0u32.into())
            .max_concurrent_uni_streams(0u32.into())
            .stream_receive_window((MAX_RESPONSE_SIZE as u32).into())
            .receive_window((MAX_RESPONSE_SIZE as u32).into())
            .send_window(crate::protocol::MAX_REQUEST_SIZE as u64)
            .datagram_receive_buffer_size(None)
            .datagram_send_buffer_size(0)
            .keep_alive_interval(Duration::from_secs(15))
            .build();
        // Give other regions a head start after a frontend fails, without making
        // that frontend permanently unavailable if it is the only one reachable.
        let attempts = self.inner.servers.iter().cloned().map(|server| {
            let endpoint = endpoint.clone();
            let transport = transport.clone();
            let delay = self.inner.servers.len() > 1 && Some(server.id) == failed;
            n0_future::stream::once_future(async move {
                if delay {
                    n0_future::time::sleep(Duration::from_millis(250)).await;
                }
                endpoint
                    .connect_with_opts(
                        server,
                        ALPN,
                        ConnectOptions::new().with_transport_config(transport),
                    )
                    .await?
                    .await
                    .map_err(Into::into)
            })
        });
        let mut attempts = MergeBounded::from_iter(attempts);
        let mut last_error = None;
        while let Some(result) = attempts.next().await {
            match result {
                Ok(conn) => return Ok(conn),
                Err(err) => last_error = Some(err),
            }
        }
        Err(last_error.unwrap_or_else(|| io::Error::other("no available lookup server").into()))
    }
}

/// Looks up a record over a temporary connection to one frontend.
pub async fn lookup(
    endpoint: &Endpoint,
    server: EndpointAddr,
    id: EndpointId,
) -> Result<Option<SignedPacket>> {
    Client::new(endpoint, [server])?.lookup(id).await
}

/// Publishes a record over a temporary connection to one frontend.
pub async fn publish(
    endpoint: &Endpoint,
    server: EndpointAddr,
    packet: &SignedPacket,
) -> Result<()> {
    Client::new(endpoint, [server])?.publish(packet).await
}
#[cfg(test)]
mod tests;
