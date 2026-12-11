//! Iroh frontend and replaceable backend adapter.
//!
//! The HTTPS adapter uses the existing pkarr GET/PUT API. Only HTTP 404 maps to
//! a missing record; other failures propagate as protocol errors. Other
//! backend adapters can implement [`Backend`] without changing the wire protocol.
mod session_cache;
pub use session_cache::SessionCache;

use std::{fmt::Debug, future::Future, io, sync::Arc, time::Duration};

use iroh::{
    Endpoint, EndpointAddr, EndpointId,
    endpoint::{Connection, ConnectionState, QuicTransportConfig},
};
use iroh_dns::pkarr::SignedPacket;
use n0_error::{Result, StdResultExt};
use n0_future::task::AbortOnDropHandle;
use reqwest::{Client, Url};
use tokio::{sync::Semaphore, task::JoinSet, time::Instant};

use crate::protocol::{
    ALPN, MAX_REQUEST_SIZE, MAX_RESPONSE_SIZE, REQUEST_TIMEOUT, Request, Response,
};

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
            .pool_max_idle_per_host(16)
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

/// Resource limits shared by all frontend identities in a process.
#[derive(Debug)]
pub struct ServerLimits {
    connections: Arc<Semaphore>,
    handshakes: Arc<Semaphore>,
    requests: Semaphore,
}
impl ServerLimits {
    /// Sets the deployment's connection ceiling and concurrent request budget.
    /// Handshakes are separately capped at 256. Idle connections consume no
    /// request permits. Share this object between frontends sharing a backend.
    pub fn new(max_connections: usize, max_concurrent_requests: usize) -> io::Result<Self> {
        if [max_connections, max_concurrent_requests]
            .iter()
            .any(|&limit| limit == 0 || limit > Semaphore::MAX_PERMITS)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid resource limit",
            ));
        }
        Ok(Self {
            connections: Arc::new(Semaphore::new(max_connections)),
            handshakes: Arc::new(Semaphore::new(256)),
            requests: Semaphore::new(max_concurrent_requests),
        })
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
            .send_window(MAX_RESPONSE_SIZE as u64)
            .datagram_receive_buffer_size(None)
            .datagram_send_buffer_size(0)
            .keep_alive_interval(Duration::from_secs(15))
            .build()
    }
    /// Starts a dedicated frontend. Sets its ALPN and bounds active handshakes
    /// plus established connections. Configure receive limits before binding
    /// with [`Self::transport_config`].
    pub fn spawn<B: Backend>(
        endpoint: Endpoint,
        backend: Arc<B>,
        limits: Arc<ServerLimits>,
    ) -> io::Result<Self> {
        Self::spawn_inner(endpoint, backend, limits, false)
    }

    /// Starts a frontend that also processes replayable 0-RTT requests.
    ///
    /// The backend must tolerate duplicate publications and prevent stale records
    /// from replacing newer records. All regular resource limits still apply.
    pub fn spawn_0rtt<B: Backend>(
        endpoint: Endpoint,
        backend: Arc<B>,
        limits: Arc<ServerLimits>,
    ) -> io::Result<Self> {
        Self::spawn_inner(endpoint, backend, limits, true)
    }

    fn spawn_inner<B: Backend>(
        endpoint: Endpoint,
        backend: Arc<B>,
        limits: Arc<ServerLimits>,
        early_data: bool,
    ) -> io::Result<Self> {
        endpoint.set_alpns(vec![ALPN.to_vec()]);
        let task = AbortOnDropHandle::new(tokio::spawn(run(
            endpoint.clone(),
            backend,
            limits,
            early_data,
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
async fn run<B: Backend>(
    endpoint: Endpoint,
    backend: Arc<B>,
    limits: Arc<ServerLimits>,
    early_data: bool,
) {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let Ok(connection_permit) = limits.connections.clone().try_acquire_owned() else {
                    incoming.refuse(); continue;
                };
                let Ok(handshake_permit) = limits.handshakes.clone().try_acquire_owned() else {
                    incoming.refuse(); continue;
                };
                let limits = limits.clone();
                let backend = backend.clone();
                tasks.spawn(async move {
                    let _connection_permit = connection_permit;
                    let result: Result<()> = async {
                        if early_data {
                            let conn = incoming.accept().anyerr()?.into_0rtt();
                            let handshake = async {
                                tokio::time::timeout(REQUEST_TIMEOUT, conn.handshake_completed()).await.anyerr()??;
                                drop(handshake_permit);
                                Ok::<_, n0_error::AnyError>(())
                            };
                            let result = tokio::try_join!(handshake, serve(conn.clone(), backend, limits));
                            conn.close(0u32.into(), b"connection finished");
                            result.map(|_| ())
                        } else {
                            let conn = tokio::time::timeout(REQUEST_TIMEOUT, incoming).await.anyerr()??;
                            drop(handshake_permit);
                            serve(conn, backend, limits).await
                        }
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
async fn serve<B: Backend, S: ConnectionState>(
    conn: Connection<S>,
    backend: Arc<B>,
    limits: Arc<ServerLimits>,
) -> Result<()> {
    let mut next_request = Instant::now();
    let result = async {
        loop {
            let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                return Ok(());
            };
            tokio::time::timeout(REQUEST_TIMEOUT, async {
                // Backpressure each connection to ten requests per second, with no
                // per-peer map or request queue. Read and verify only after pacing.
                tokio::time::sleep_until(next_request).await;
                next_request = Instant::now() + Duration::from_millis(100);
                let bytes = recv.read_to_end(MAX_REQUEST_SIZE).await.anyerr()?;
                let Ok(_permit) = limits.requests.try_acquire() else {
                    send.write_all(&Response::Unavailable.encode())
                        .await
                        .anyerr()?;
                    send.finish().anyerr()?;
                    return Ok(());
                };
                let request = Request::decode(&bytes)?;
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
                    Request::Publish(packet) => backend
                        .publish(packet.0)
                        .await
                        .map(|()| Response::Published),
                };
                let response = match response {
                    Ok(response) => response,
                    Err(err) => {
                        tracing::debug!(%err, "lookup backend failed");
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
mod tests;
