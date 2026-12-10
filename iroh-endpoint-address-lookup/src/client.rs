//! Publish and resolve address records over authenticated iroh connections.
//!
//! Each connection is reused, with one request per bidirectional stream, terminated
//! by FIN. Request 0 is followed by a 32-byte endpoint ID; request 1 is followed
//! by a full signed pkarr packet. Responses are 0 (missing), 1 followed by a
//! signed record, or 2 (publication accepted), each terminated by FIN.
//! Publishers must authenticate as the record's ID. Clients verify signatures
//! and requested identities. This version uses existing signed records; future
//! address envelopes require a new protocol version.

use std::{collections::BTreeSet, io, sync::Arc, time::Duration};

use iroh::{
    Endpoint, EndpointAddr, EndpointId, SecretKey,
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

/// Publishes and resolves through one selected frontend of a shared backend.
///
/// Connection attempts race; the first successful handshake wins. Only that
/// connection is retained and reused. Independent backends should use separate
/// instances of this service.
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
    updates: Watchable<Option<EndpointData>>,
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
            .set(Some(data.apply_filter(&self.filter).into_owned()))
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

struct Publisher {
    client: Client,
    secret_key: SecretKey,
    watcher: n0_watcher::Direct<Option<EndpointData>>,
    ttl: u32,
    interval: Duration,
}

impl Publisher {
    async fn run(mut self) {
        let mut failures = 0u64;
        loop {
            let mut delay = self.interval;
            if let Some(data) = self.watcher.get() {
                let endpoint = self.client.inner.endpoint.clone();
                if endpoint.is_closed() {
                    break;
                }
                let result = async {
                    let info = EndpointInfo::from_parts(self.secret_key.public(), data);
                    let packet = info.to_pkarr_signed_packet(&self.secret_key, self.ttl)?;
                    self.client.publish(&packet).await?;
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
pub struct Client {
    inner: Arc<ClientInner>,
}

#[derive(Debug)]
struct ClientInner {
    endpoint: Endpoint,
    endpoint_id: EndpointId,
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
    pub fn new(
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
                endpoint_id: endpoint.id(),
                servers,
                session: tokio::sync::Mutex::new(Session::default()),
            }),
        })
    }

    /// Resolves a record, verifying its signature and requested identity.
    pub async fn lookup(&self, id: EndpointId) -> Result<Option<SignedPacket>> {
        let request = Request::Resolve(id).encode();
        self.request(&request, |bytes| match Response::decode(bytes)? {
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

    /// Publishes a signed record belonging to this client's endpoint.
    ///
    /// An acknowledgement means the store accepted the request; an existing newer
    /// record is retained. The server verifies signature and connection identity.
    pub async fn publish(&self, packet: &SignedPacket) -> Result<()> {
        if packet.public_key() != self.inner.endpoint_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "publication must belong to the connected endpoint",
            )
            .into());
        }
        let request = Request::Publish(packet.clone()).encode();
        self.request(&request, |bytes| {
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

    async fn request<T>(&self, request: &[u8], decode: impl Fn(&[u8]) -> Result<T>) -> Result<T> {
        // Bound time queued behind another request as well as network time.
        let mut session = n0_future::time::timeout(REQUEST_TIMEOUT, self.inner.session.lock())
            .await
            .anyerr()?;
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
            let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
            send.write_all(request).await.anyerr()?;
            send.finish().anyerr()?;
            let bytes = recv.read_to_end(MAX_RESPONSE_SIZE).await.anyerr()?;
            decode(&bytes)
        })
        .await
        .anyerr()
        .and_then(|result| result);
        if result.is_err()
            && let Some(conn) = session.connection.take()
        {
            session.failed = Some(conn.remote_id());
            conn.close(0u32.into(), b"request failed");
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

/// Looks up a record using a temporary client. For repeated requests use [`Client`].
pub async fn lookup(
    endpoint: &Endpoint,
    server: EndpointAddr,
    id: EndpointId,
) -> Result<Option<SignedPacket>> {
    Client::new(endpoint, [server])?.lookup(id).await
}

/// Publishes a record using a temporary client. For repeated requests use [`Client`].
pub async fn publish(
    endpoint: &Endpoint,
    server: EndpointAddr,
    packet: &SignedPacket,
) -> Result<()> {
    Client::new(endpoint, [server])?.publish(packet).await
}
#[cfg(test)]
mod tests {
    use iroh::{SecretKey, endpoint::presets};

    use super::*;
    use crate::protocol::MAX_REQUEST_SIZE;

    #[tokio::test]
    async fn bootstrap_exclusions_and_shutdown() -> Result<()> {
        let endpoint = Endpoint::bind(presets::Minimal).await?;
        let first = EndpointAddr::new(SecretKey::generate().public())
            .with_ip_addr("127.0.0.1:1".parse().unwrap());
        let second = EndpointAddr::new(SecretKey::generate().public())
            .with_ip_addr("127.0.0.1:2".parse().unwrap());
        let excluded = SecretKey::generate().public();
        let lookup = IrohAddressLookup::builder([first.clone(), second.clone()])
            .exclude([excluded])
            .into_address_lookup(&endpoint)?;
        for id in [first.id, second.id, excluded] {
            assert!(lookup.resolve(id).is_none());
        }
        assert!(
            IrohAddressLookup::builder([])
                .into_address_lookup(&endpoint)
                .is_err()
        );
        assert!(
            IrohAddressLookup::builder([EndpointAddr::new(first.id)])
                .into_address_lookup(&endpoint)
                .is_err()
        );
        endpoint.close().await;
        drop(endpoint);
        assert!(
            lookup
                .resolve(SecretKey::generate().public())
                .unwrap()
                .next()
                .await
                .unwrap()
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn explicit_close_releases_owned_provider() -> Result<()> {
        let endpoint = Endpoint::bind(presets::Minimal).await?;
        let server = EndpointAddr::new(SecretKey::generate().public())
            .with_ip_addr("127.0.0.1:1".parse().unwrap());
        let service =
            Arc::new(IrohAddressLookup::builder([server]).into_address_lookup(&endpoint)?);
        let weak = Arc::downgrade(&service);
        endpoint.address_lookup()?.add(service);
        endpoint.close().await;
        assert!(weak.upgrade().is_none());
        Ok(())
    }

    #[tokio::test]
    async fn one_frontend_connection_reused_and_failed_over() -> Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        async fn frontend(
            endpoint: Endpoint,
            active: Arc<AtomicUsize>,
            publications: Arc<AtomicUsize>,
        ) {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    incoming = endpoint.accept() => {
                        let Some(incoming) = incoming else { break };
                        let active = active.clone();
                        let publications = publications.clone();
                        tasks.spawn(async move {
                            let Ok(conn) = incoming.await else { return };
                            active.fetch_add(1, Ordering::SeqCst);
                            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                                let Ok(request) = recv.read_to_end(MAX_REQUEST_SIZE).await else { break };
                                let response = if request[0] == 1 {
                                    publications.fetch_add(1, Ordering::SeqCst);
                                    2
                                } else { 0 };
                                if send.write_all(&[response]).await.is_err() { break; }
                                if send.finish().is_err() { break; }
                            }
                            active.fetch_sub(1, Ordering::SeqCst);
                        });
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {},
                }
            }
        }
        let first = Endpoint::builder(presets::Minimal)
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await?;
        let second = Endpoint::builder(presets::Minimal)
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await?;
        let active = [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
        let pubs = [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
        let tasks = [
            tokio::spawn(frontend(first.clone(), active[0].clone(), pubs[0].clone())),
            tokio::spawn(frontend(second.clone(), active[1].clone(), pubs[1].clone())),
        ];
        let endpoint = Endpoint::bind(presets::Minimal).await?;
        let client = Client::new(&endpoint, [first.addr(), second.addr()])?;
        let packet =
            EndpointInfo::new(endpoint.id()).to_pkarr_signed_packet(endpoint.secret_key(), 60)?;
        client.publish(&packet).await?;
        let (selected, connection_id) = {
            let session = client.inner.session.lock().await;
            let conn = session.connection.as_ref().unwrap();
            (conn.remote_id(), conn.stable_id())
        };
        for _ in 0..3 {
            assert!(client.lookup(endpoint.id()).await?.is_none());
            client.publish(&packet).await?;
            assert_eq!(
                client
                    .inner
                    .session
                    .lock()
                    .await
                    .connection
                    .as_ref()
                    .unwrap()
                    .stable_id(),
                connection_id
            );
        }
        let selected_index = usize::from(selected == second.id());
        assert_eq!(pubs[selected_index].load(Ordering::SeqCst), 4);
        assert_eq!(pubs[1 - selected_index].load(Ordering::SeqCst), 0);
        n0_future::time::timeout(Duration::from_secs(2), async {
            while active[0].load(Ordering::SeqCst) + active[1].load(Ordering::SeqCst) != 1 {
                n0_future::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .anyerr()?;
        if selected_index == 0 {
            first.close().await;
        } else {
            second.close().await;
        }
        // A request already in flight can fail; a subsequent request reconnects.
        n0_future::time::timeout(Duration::from_secs(5), async {
            while client.publish(&packet).await.is_err() {
                n0_future::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .anyerr()?;
        assert_eq!(pubs[1 - selected_index].load(Ordering::SeqCst), 1);
        assert_ne!(
            client
                .inner
                .session
                .lock()
                .await
                .connection
                .as_ref()
                .unwrap()
                .remote_id(),
            selected
        );
        drop(client);
        endpoint.close().await;
        first.close().await;
        second.close().await;
        for task in tasks {
            task.await.anyerr()?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn publish_and_lookup_without_udp() -> Result<()> {
        let (relays, relay_url, _guard) = iroh::test_utils::run_relay_server_with(false).await?;
        let builder = || {
            Endpoint::builder(presets::Minimal)
                .clear_ip_transports()
                .relay_mode(iroh::RelayMode::Custom(relays.clone()))
                .ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify())
        };
        let server = builder().alpns(vec![ALPN.to_vec()]).bind().await?;
        let endpoint = builder().bind().await?;
        assert!(server.bound_sockets().is_empty());
        assert!(endpoint.bound_sockets().is_empty());
        n0_future::time::timeout(Duration::from_secs(5), server.online())
            .await
            .anyerr()?;
        let task = tokio::spawn({
            let server = server.clone();
            async move {
                let conn = server.accept().await.unwrap().await.unwrap();
                let mut record = None;
                for _ in 0..2 {
                    let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                    let bytes = recv.read_to_end(MAX_REQUEST_SIZE).await.unwrap();
                    let response = match bytes[0] {
                        1 => {
                            let packet = SignedPacket::from_bytes(&bytes[1..]).unwrap();
                            assert_eq!(packet.public_key(), conn.remote_id());
                            record = Some(packet);
                            vec![2]
                        }
                        0 => {
                            let mut bytes = vec![1];
                            bytes.extend_from_slice(record.as_ref().unwrap().as_bytes());
                            bytes
                        }
                        _ => panic!("unexpected request"),
                    };
                    send.write_all(&response).await.unwrap();
                    send.finish().unwrap();
                }
                conn.closed().await;
            }
        });
        let client = Client::new(
            &endpoint,
            [EndpointAddr::new(server.id()).with_relay_url(relay_url)],
        )?;
        let packet = EndpointInfo::from(endpoint.addr())
            .to_pkarr_signed_packet(endpoint.secret_key(), 60)?;
        client.publish(&packet).await?;
        assert_eq!(
            client.lookup(endpoint.id()).await?.unwrap().as_bytes(),
            packet.as_bytes()
        );
        drop(client);
        task.await.anyerr()?;
        endpoint.close().await;
        server.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn rejects_invalid_responses() -> Result<()> {
        let key = SecretKey::generate();
        let packet = EndpointInfo::new(key.public()).to_pkarr_signed_packet(&key, 60)?;
        let mut valid = vec![1];
        valid.extend_from_slice(packet.as_bytes());
        let mut corrupt = valid.clone();
        corrupt[40] ^= 1;
        for response in [
            vec![],
            vec![2],
            vec![0, 0],
            vec![1],
            vec![1; MAX_RESPONSE_SIZE + 1],
            corrupt,
            valid,
        ] {
            let server = Endpoint::builder(presets::Minimal)
                .alpns(vec![ALPN.to_vec()])
                .bind()
                .await?;
            let client = Endpoint::bind(presets::Minimal).await?;
            let task = tokio::spawn({
                let server = server.clone();
                async move {
                    let conn = server.accept().await.unwrap().await.unwrap();
                    let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                    recv.read_to_end(33).await.unwrap();
                    let _ = send.write_all(&response).await;
                    let _ = send.finish();
                    conn.closed().await;
                }
            });
            // Even the correctly signed response has the wrong requested identity.
            assert!(
                lookup(&client, server.addr(), SecretKey::generate().public())
                    .await
                    .is_err()
            );
            task.await.anyerr()?;
            client.close().await;
            server.close().await;
        }
        Ok(())
    }
}
