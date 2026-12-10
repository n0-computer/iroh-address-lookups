//! Iroh frontend and replaceable backend adapter.
//!
//! The HTTPS adapter uses the existing pkarr GET/PUT API. Only HTTP 404 maps to
//! a missing record; other failures propagate as protocol errors. A future
//! Valisk adapter can implement [`Backend`] without changing the wire protocol.
use std::{fmt::Debug, future::Future, io, sync::Arc, time::Duration};

use iroh::{
    Endpoint, EndpointAddr, EndpointId,
    endpoint::{Connection, QuicTransportConfig},
};
use iroh_dns::pkarr::SignedPacket;
use n0_error::{Result, StdResultExt};
use n0_future::task::AbortOnDropHandle;
use reqwest::{Client, Url};
use tokio::task::JoinSet;

use crate::protocol::{ALPN, MAX_REQUEST_SIZE, REQUEST_TIMEOUT, Request, Response};

/// The backend used by one or several regional iroh frontends.
pub trait Backend: Debug + Send + Sync + 'static {
    /// Resolve a record. Only a genuine absence should return `None`.
    fn resolve(&self, id: EndpointId) -> impl Future<Output = Result<Option<SignedPacket>>> + Send;
    /// Publish a verified record. Return only after backend acceptance.
    fn publish(&self, packet: SignedPacket) -> impl Future<Output = Result<()>> + Send;
}

/// Adapter for an existing HTTPS pkarr relay, such as iroh-dns-server.
#[derive(Debug, Clone)]
pub struct HttpsBackend {
    url: Url,
    client: Client,
}
impl HttpsBackend {
    /// Creates an HTTPS backend with a five-second timeout and no redirects.
    /// `url` is the pkarr base URL, e.g. `https://dns.iroh.link/pkarr`.
    pub fn new(url: Url) -> Result<Self> {
        if url.scheme() != "https"
            || url.cannot_be_a_base()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "backend must be an HTTPS base URL without query or fragment",
            )
            .into());
        }
        let tls = iroh::tls::CaTlsConfig::default().client_config(iroh::tls::default_provider())?;
        let client = Client::builder()
            .tls_backend_preconfigured(tls)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .anyerr()?;
        Ok(Self { url, client })
    }
    fn record_url(&self, id: EndpointId) -> Result<Url> {
        let mut url = self.url.clone();
        url.path_segments_mut()
            .map_err(|_| io::Error::other("invalid backend URL"))?
            .pop_if_empty()
            .push(&id.to_z32());
        Ok(url)
    }
}
impl Backend for HttpsBackend {
    async fn resolve(&self, id: EndpointId) -> Result<Option<SignedPacket>> {
        let mut response = self
            .client
            .get(self.record_url(id)?)
            .send()
            .await
            .anyerr()?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(
                io::Error::other(format!("backend GET failed: {}", response.status())).into(),
            );
        }
        const MAX_PAYLOAD: usize = SignedPacket::MAX_BYTES - 32;
        if response
            .content_length()
            .is_some_and(|len| len > MAX_PAYLOAD as u64)
        {
            return Err(io::Error::other("oversized backend record").into());
        }
        let mut payload = Vec::new();
        while let Some(chunk) = response.chunk().await.anyerr()? {
            if chunk.len() > MAX_PAYLOAD - payload.len() {
                return Err(io::Error::other("oversized backend record").into());
            }
            payload.extend_from_slice(&chunk);
        }
        Ok(Some(SignedPacket::from_relay_payload(&id, &payload)?))
    }
    async fn publish(&self, packet: SignedPacket) -> Result<()> {
        let response = self
            .client
            .put(self.record_url(packet.public_key())?)
            .body(packet.to_relay_payload())
            .send()
            .await
            .anyerr()?;
        if !response.status().is_success() {
            return Err(
                io::Error::other(format!("backend PUT failed: {}", response.status())).into(),
            );
        }
        Ok(())
    }
}

/// A running frontend on a dedicated iroh endpoint.
///
/// Multiple instances can share one backend. Call [`Self::shutdown`] to close
/// the endpoint and wait for the bounded set of connection tasks to exit.
#[derive(Debug)]
pub struct Server {
    endpoint: Endpoint,
    task: AbortOnDropHandle<()>,
}
impl Server {
    /// Receive limits suitable for this small control protocol.
    /// Use this on the endpoint builder before binding.
    pub fn transport_config() -> QuicTransportConfig {
        QuicTransportConfig::builder()
            .max_concurrent_bidi_streams(1u32.into())
            .max_concurrent_uni_streams(0u32.into())
            .receive_window((MAX_REQUEST_SIZE as u32).into())
            .stream_receive_window((MAX_REQUEST_SIZE as u32).into())
            .build()
    }
    /// Starts a dedicated frontend. Sets its ALPN and bounds active handshakes
    /// plus established connections. Configure receive limits before binding
    /// with [`Self::transport_config`].
    pub fn spawn<B: Backend>(
        endpoint: Endpoint,
        backend: Arc<B>,
        max_connections: usize,
    ) -> io::Result<Self> {
        if max_connections == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_connections must be positive",
            ));
        }
        endpoint.set_alpns(vec![ALPN.to_vec()]);
        let task = AbortOnDropHandle::new(tokio::spawn(run(
            endpoint.clone(),
            backend,
            max_connections,
        )));
        Ok(Self { endpoint, task })
    }
    /// Current addresses to distribute to clients out of band.
    pub fn addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }
    /// Closes connections and waits for the accept task to stop.
    pub async fn shutdown(self) -> Result<()> {
        self.endpoint.close().await;
        self.task.await.anyerr()?;
        Ok(())
    }
}
async fn run<B: Backend>(endpoint: Endpoint, backend: Arc<B>, max_connections: usize) {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                if tasks.len() >= max_connections { incoming.refuse(); continue; }
                let backend = backend.clone();
                tasks.spawn(async move {
                    let result: Result<()> = async {
                        let conn = tokio::time::timeout(REQUEST_TIMEOUT, incoming).await.anyerr()??;
                        serve(conn, backend).await
                    }.await;
                    if let Err(err) = result { tracing::debug!(%err, "frontend connection failed"); }
                });
            }
            _ = tasks.join_next(), if !tasks.is_empty() => {},
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}
async fn serve<B: Backend>(conn: Connection, backend: Arc<B>) -> Result<()> {
    let result = async {
        loop {
            let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                return Ok(());
            };
            tokio::time::timeout(REQUEST_TIMEOUT, async {
                let request = Request::decode(&recv.read_to_end(MAX_REQUEST_SIZE).await.anyerr()?)?;
                let response: Result<Response> = match request {
                    Request::Resolve(id) => {
                        backend.resolve(id).await.and_then(|packet| match packet {
                            Some(packet) if packet.public_key() == id => {
                                Ok(Response::Record(packet))
                            }
                            Some(_) => {
                                Err(io::Error::other("backend record identity mismatch").into())
                            }
                            None => Ok(Response::Missing),
                        })
                    }
                    Request::Publish(packet) => {
                        if packet.public_key() != conn.remote_id() {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "publication identity mismatch",
                            )
                            .into());
                        }
                        backend.publish(packet).await.map(|()| Response::Published)
                    }
                };
                let response = match response {
                    Ok(response) => response,
                    Err(err) => {
                        tracing::warn!(%err, "lookup backend failed");
                        Response::Unavailable
                    }
                };
                send.write_all(&response.encode()).await.anyerr()?;
                send.finish().anyerr()?;
                Ok::<_, n0_error::AnyError>(())
            })
            .await
            .anyerr()??;
        }
    }
    .await;
    conn.close(0u32.into(), b"request failed or client closed");
    result
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        sync::{
            Mutex,
            atomic::{AtomicU16, Ordering},
        },
    };

    use axum::{
        Router,
        body::{Body, Bytes},
        extract::{Path, State},
        http::StatusCode,
        response::{IntoResponse, Response as HttpResponse},
        routing::get,
    };
    use iroh::{SecretKey, endpoint::presets};

    use super::*;
    #[derive(Debug, Default)]
    struct StateInner {
        records: Mutex<HashMap<String, Vec<u8>>>,
        status: AtomicU16,
    }
    async fn get_record(
        State(state): State<Arc<StateInner>>,
        Path(id): Path<String>,
    ) -> HttpResponse {
        if let Ok(status) = StatusCode::from_u16(state.status.load(Ordering::SeqCst)) {
            return status.into_response();
        }
        match state.records.lock().unwrap().get(&id).cloned() {
            Some(bytes) => HttpResponse::new(Body::from(bytes)),
            None => StatusCode::NOT_FOUND.into_response(),
        }
    }
    async fn put_record(
        State(state): State<Arc<StateInner>>,
        Path(id): Path<String>,
        bytes: Bytes,
    ) -> HttpResponse {
        if let Ok(status) = StatusCode::from_u16(state.status.load(Ordering::SeqCst)) {
            return status.into_response();
        }
        let key = EndpointId::from_z32(&id).unwrap();
        if SignedPacket::from_relay_payload(&key, &bytes).is_err() {
            return StatusCode::BAD_REQUEST.into_response();
        }
        state.records.lock().unwrap().insert(id, bytes.to_vec());
        StatusCode::NO_CONTENT.into_response()
    }
    async fn backend() -> Result<(HttpsBackend, Arc<StateInner>, AbortOnDropHandle<()>)> {
        let state = Arc::new(StateInner::default());
        let app = Router::new()
            .route("/pkarr/{id}", get(get_record).put(put_record))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/pkarr/", listener.local_addr()?)
            .parse()
            .anyerr()?;
        let task = AbortOnDropHandle::new(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        // HTTP is only used by this local mock; the public constructor requires HTTPS.
        let mut backend = HttpsBackend::new("https://localhost/pkarr".parse().anyerr()?)?;
        backend.url = url;
        Ok((backend, state, task))
    }
    #[tokio::test]
    async fn https_adapter_status_and_size_limits() -> Result<()> {
        assert!(HttpsBackend::new("http://localhost/pkarr".parse().anyerr()?).is_err());
        let (backend, state, _guard) = backend().await?;
        let key = SecretKey::generate();
        assert!(backend.resolve(key.public()).await?.is_none());
        let packet =
            SignedPacket::from_txt_strings(&key, "_iroh", ["relay=https://relay.example"], 30)?;
        backend.publish(packet.clone()).await?;
        assert_eq!(
            backend.resolve(key.public()).await?.unwrap().as_bytes(),
            packet.as_bytes()
        );
        for status in [302, 401, 429, 500] {
            state.status.store(status, Ordering::SeqCst);
            assert!(backend.resolve(key.public()).await.is_err());
            assert!(backend.publish(packet.clone()).await.is_err());
        }
        state.status.store(0, Ordering::SeqCst);
        state
            .records
            .lock()
            .unwrap()
            .insert(key.public().to_z32(), vec![0; SignedPacket::MAX_BYTES + 1]);
        assert!(backend.resolve(key.public()).await.is_err());
        state
            .records
            .lock()
            .unwrap()
            .insert(key.public().to_z32(), vec![0; 100]);
        assert!(backend.resolve(key.public()).await.is_err());
        Ok(())
    }
    async fn frontend<B: Backend>(backend: Arc<B>) -> Result<Server> {
        let endpoint = Endpoint::builder(presets::Minimal)
            .transport_config(Server::transport_config())
            .bind()
            .await?;
        Ok(Server::spawn(endpoint, backend, 16)?)
    }
    #[cfg(feature = "client")]
    #[tokio::test]
    async fn publish_resolve_refresh_and_backend_failure() -> Result<()> {
        use iroh::{address_lookup::AddrFilter, endpoint_info::EndpointInfo};
        let (backend, state, _guard) = backend().await?;
        let server = frontend(Arc::new(backend)).await?;
        let target = Endpoint::builder(presets::Minimal)
            .alpns(vec![b"test-app".to_vec()])
            .address_lookup(
                crate::IrohAddressLookup::builder([server.addr()])
                    .addr_filter(AddrFilter::unfiltered())
                    .republish_interval(Duration::from_millis(100)),
            )
            .bind()
            .await?;
        let endpoint = Endpoint::builder(presets::Minimal)
            .address_lookup(crate::IrohAddressLookup::builder([server.addr()]))
            .bind()
            .await?;
        let client = crate::Client::new(&endpoint, [server.addr()])?;
        let packet = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(packet) = client.lookup(target.id()).await? {
                    break Ok::<_, n0_error::AnyError>(packet);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .anyerr()??;
        assert!(
            state
                .records
                .lock()
                .unwrap()
                .contains_key(&target.id().to_z32())
        );
        target.set_user_data_for_address_lookup(Some("updated".parse()?));
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let latest = client.lookup(target.id()).await?.unwrap();
                if latest.timestamp() > packet.timestamp()
                    && EndpointInfo::from_pkarr_signed_packet(&latest)?
                        .user_data()
                        .is_some()
                {
                    break Ok::<_, n0_error::AnyError>(());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .anyerr()??;
        tokio::time::timeout(Duration::from_secs(3), async {
            let (outgoing, incoming) =
                tokio::join!(endpoint.connect(target.id(), b"test-app"), async {
                    target.accept().await.unwrap().await
                });
            let outgoing = outgoing?;
            let incoming = incoming?;
            outgoing.close(0u32.into(), b"done");
            incoming.closed().await;
            Ok::<_, n0_error::AnyError>(())
        })
        .await
        .anyerr()??;
        assert!(
            client
                .lookup(SecretKey::generate().public())
                .await?
                .is_none()
        );
        let own =
            EndpointInfo::new(endpoint.id()).to_pkarr_signed_packet(endpoint.secret_key(), 30)?;
        state.status.store(500, Ordering::SeqCst);
        assert!(client.lookup(target.id()).await.is_err());
        assert!(client.publish(&own).await.is_err());
        state.status.store(0, Ordering::SeqCst);
        client.publish(&own).await?;
        assert_eq!(
            client.lookup(endpoint.id()).await?.unwrap().as_bytes(),
            own.as_bytes()
        );
        drop(client);
        endpoint.close().await;
        target.close().await;
        server.shutdown().await?;
        Ok(())
    }
    #[tokio::test]
    async fn frontend_rejects_bad_publications_before_backend() -> Result<()> {
        let (backend, state, _guard) = backend().await?;
        let server = frontend(Arc::new(backend)).await?;
        let endpoint = Endpoint::bind(presets::Minimal).await?;
        let other = SecretKey::generate();
        let packet =
            SignedPacket::from_txt_strings(&other, "_iroh", ["relay=https://relay.example"], 30)?;
        let foreign = Request::Publish(packet).encode();
        let own = SignedPacket::from_txt_strings(
            endpoint.secret_key(),
            "_iroh",
            ["relay=https://relay.example"],
            30,
        )?;
        let mut corrupt = Request::Publish(own).encode();
        corrupt[40] ^= 1;
        for request in [
            foreign,
            corrupt,
            vec![1],
            vec![1; MAX_REQUEST_SIZE + 1],
            vec![9],
        ] {
            let conn = endpoint.connect(server.addr(), ALPN).await?;
            let result: Result<Vec<u8>> = tokio::time::timeout(Duration::from_secs(2), async {
                let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
                send.write_all(&request).await.anyerr()?;
                send.finish().anyerr()?;
                recv.read_to_end(crate::protocol::MAX_RESPONSE_SIZE)
                    .await
                    .anyerr()
            })
            .await
            .anyerr()?;
            assert!(result.is_err());
            conn.close(0u32.into(), b"done");
        }
        assert!(state.records.lock().unwrap().is_empty());
        endpoint.close().await;
        server.shutdown().await?;
        Ok(())
    }
    #[cfg(feature = "client")]
    #[tokio::test]
    #[ignore = "read-only production HTTPS smoke test"]
    async fn production_resolve_via_frontend() -> Result<()> {
        let backend = HttpsBackend::new("https://dns.iroh.link/pkarr".parse().anyerr()?)?;
        let server = frontend(Arc::new(backend)).await?;
        let endpoint = Endpoint::bind(presets::Minimal).await?;
        let client = crate::Client::new(&endpoint, [server.addr()])?;
        assert!(
            client
                .lookup(SecretKey::generate().public())
                .await?
                .is_none()
        );
        drop(client);
        endpoint.close().await;
        server.shutdown().await?;
        Ok(())
    }
}
