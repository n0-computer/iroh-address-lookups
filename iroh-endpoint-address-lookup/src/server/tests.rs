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
async fn get_record(State(state): State<Arc<StateInner>>, Path(id): Path<String>) -> HttpResponse {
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
    Ok(Server::spawn(
        endpoint,
        backend,
        Arc::new(ServerLimits::new(16, 16)?),
    )?)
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
    let client = crate::client::Client::new(&endpoint, [server.addr()])?;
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
    let own = EndpointInfo::new(endpoint.id()).to_pkarr_signed_packet(endpoint.secret_key(), 30)?;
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
    let own = SignedPacket::from_txt_strings(
        endpoint.secret_key(),
        "_iroh",
        ["relay=https://relay.example"],
        30,
    )?;
    let mut corrupt = Request::Publish(own.into()).encode();
    corrupt[40] ^= 1;
    for request in [corrupt, vec![1], vec![1; MAX_REQUEST_SIZE + 1], vec![9]] {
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
async fn overload_pacing_and_forwarded_publication() -> Result<()> {
    let (backend, state, _guard) = backend().await?;
    let limits = Arc::new(ServerLimits::new(1024, 1)?);
    let frontend_endpoint = Endpoint::builder(presets::Minimal)
        .transport_config(Server::transport_config())
        .bind()
        .await?;
    let server = Server::spawn(frontend_endpoint, Arc::new(backend), limits.clone())?;
    let endpoint = Endpoint::bind(presets::Minimal).await?;
    let conn = endpoint.connect(server.addr(), ALPN).await?;
    async fn exchange(conn: &Connection, request: Request) -> Result<Response> {
        let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
        send.write_all(&request.encode()).await.anyerr()?;
        send.finish().anyerr()?;
        Response::decode(&recv.read_to_end(MAX_RESPONSE_SIZE).await.anyerr()?)
    }
    let other = SecretKey::generate();
    let packet =
        SignedPacket::from_txt_strings(&other, "_iroh", ["relay=https://relay.example"], 30)?;
    // Saturation rejects work immediately without touching the backend.
    let permit = limits.requests.acquire().await.anyerr()?;
    let start = Instant::now();
    assert!(matches!(
        exchange(&conn, Request::Publish(packet.clone().into())).await?,
        Response::Unavailable
    ));
    assert!(state.records.lock().unwrap().is_empty());
    drop(permit);
    // The same connection remains usable, subject to per-connection pacing.
    assert!(matches!(
        exchange(&conn, Request::Publish(packet.clone().into())).await?,
        Response::Published
    ));
    assert!(start.elapsed() >= Duration::from_millis(100));
    assert!(matches!(
        exchange(&conn, Request::Resolve(other.public())).await?,
        Response::Record(_)
    ));
    // The public client also permits forwarding another endpoint's record.
    let client = crate::client::Client::new(&endpoint, [server.addr()])?;
    client.publish(&packet).await?;
    assert_eq!(
        client.lookup(other.public()).await?.unwrap().as_bytes(),
        packet.as_bytes()
    );
    drop(client);
    endpoint.close().await;
    server.shutdown().await?;
    assert_eq!(limits.connections.available_permits(), 1024);
    assert_eq!(limits.requests.available_permits(), 1);
    assert_eq!(limits.handshakes.available_permits(), 256);
    Ok(())
}

#[cfg(all(feature = "client", feature = "irpc"))]
#[tokio::test]
async fn irpc_interoperability() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(10), async {
        use crate::protocol::{Publish, RequestMessage};
        let (backend, state, _guard) = backend().await?;
        let server = frontend(Arc::new(backend)).await?;
        let endpoint = Endpoint::bind(presets::Minimal).await?;
        let key = SecretKey::generate();
        let packet = SignedPacket::from_txt_strings(
            &key, "_iroh", ["relay=https://relay.example"], 30,
        )?;
        // Actual irpc client -> our manually limited server.
        let conn = endpoint.connect(server.addr(), ALPN).await?;
        let client = irpc::Client::<Request>::boxed(conn.clone());
        assert!(matches!(client.rpc(Publish(packet.clone())).await?, Response::Published));
        assert!(matches!(client.rpc(key.public()).await?, Response::Record(p) if p.as_bytes() == packet.as_bytes()));
        assert!(matches!(client.rpc(SecretKey::generate().public()).await?, Response::Missing));
        state.status.store(500, Ordering::SeqCst);
        assert!(matches!(client.rpc(key.public()).await?, Response::Unavailable));
        conn.close(0u32.into(), b"done");
        server.shutdown().await?;

        // Our manual client -> actual irpc request reader and oneshot sender.
        let server = Endpoint::builder(presets::Minimal)
            .alpns(vec![ALPN.to_vec()]).bind().await?;
        let task = tokio::spawn({
            let server = server.clone();
            async move {
                let conn = server.accept().await.unwrap().await?;
                let mut record = None;
                for _ in 0..2 {
                    match irpc::rpc::read_request::<Request>(&conn).await?.unwrap() {
                        RequestMessage::Publish(msg) => {
                            record = Some(msg.inner.0);
                            msg.tx.send(Response::Published).await?;
                        }
                        RequestMessage::Resolve(msg) => {
                            let packet: SignedPacket = record.take().unwrap();
                            assert_eq!(msg.inner, packet.public_key());
                            msg.tx.send(Response::Record(packet)).await?;
                        }
                    }
                }
                conn.closed().await;
                Ok::<_, n0_error::AnyError>(())
            }
        });
        let client = crate::client::Client::new(&endpoint, [server.addr()])?;
        client.publish(&packet).await?;
        assert_eq!(client.lookup(key.public()).await?.unwrap().as_bytes(), packet.as_bytes());
        drop(client);
        task.await.anyerr()??;
        endpoint.close().await;
        server.close().await;
        Ok::<_, n0_error::AnyError>(())
    }).await.anyerr()?
}

#[cfg(feature = "client")]
#[tokio::test]
#[ignore = "read-only production HTTPS smoke test"]
async fn production_resolve_via_frontend() -> Result<()> {
    let backend = HttpsBackend::new("https://dns.iroh.link/pkarr".parse().anyerr()?)?;
    let server = frontend(Arc::new(backend)).await?;
    let endpoint = Endpoint::bind(presets::Minimal).await?;
    let client = crate::client::Client::new(&endpoint, [server.addr()])?;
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
