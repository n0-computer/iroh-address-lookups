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
    let service = Arc::new(IrohAddressLookup::builder([server]).into_address_lookup(&endpoint)?);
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
                            let response = if matches!(Request::decode(&request), Ok(Request::Publish(_))) {
                                publications.fetch_add(1, Ordering::SeqCst);
                                Response::Published
                            } else { Response::Missing };
                            if send.write_all(&response.encode()).await.is_err() { break; }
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
                let response = match Request::decode(&bytes).unwrap() {
                    Request::Publish(packet) => {
                        record = Some(packet.0);
                        Response::Published.encode()
                    }
                    Request::Resolve(_) => {
                        Response::Record(record.as_ref().unwrap().clone()).encode()
                    }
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
    let packet =
        EndpointInfo::from(endpoint.addr()).to_pkarr_signed_packet(endpoint.secret_key(), 60)?;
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
async fn unavailable_or_slow_response_reselects_frontend() -> Result<()> {
    for slow in [false, true] {
        let failed = Endpoint::builder(presets::Minimal)
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await?;
        let healthy = Endpoint::builder(presets::Minimal)
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await?;
        let endpoint = Endpoint::bind(presets::Minimal).await?;
        let client = Client::new(&endpoint, [failed.addr(), healthy.addr()])?;
        // Start with an established connection to the frontend whose backend is down.
        let (outgoing, incoming) = tokio::join!(endpoint.connect(failed.addr(), ALPN), async {
            failed.accept().await.unwrap().await
        });
        let incoming = incoming?;
        client.inner.session.lock().await.connection = Some(outgoing?);
        let failed_task = tokio::spawn(async move {
            let (mut send, mut recv) = incoming.accept_bi().await.unwrap();
            recv.read_to_end(MAX_REQUEST_SIZE).await.unwrap();
            let response = if slow {
                tokio::time::sleep(SLOW_REQUEST_THRESHOLD + Duration::from_millis(50)).await;
                Response::Missing
            } else {
                Response::Unavailable
            };
            send.write_all(&response.encode()).await.unwrap();
            send.finish().unwrap();
            // The frontend does not close the connection; the client must do so.
            incoming.closed().await;
        });
        let healthy_task = tokio::spawn({
            let healthy = healthy.clone();
            async move {
                let conn = healthy.accept().await.unwrap().await.unwrap();
                for response in [Response::Missing, Response::Published] {
                    let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                    recv.read_to_end(MAX_REQUEST_SIZE).await.unwrap();
                    send.write_all(&response.encode()).await.unwrap();
                    send.finish().unwrap();
                }
                conn.closed().await;
            }
        });
        let id = SecretKey::generate().public();
        let result = client.lookup(id).await;
        if slow {
            assert!(result?.is_none());
        } else {
            assert!(result.is_err());
        }
        {
            let session = client.inner.session.lock().await;
            assert!(session.connection.is_none());
            assert_eq!(session.failed, Some(failed.id()));
        }
        n0_future::time::timeout(REQUEST_TIMEOUT, failed_task)
            .await
            .anyerr()?
            .anyerr()?;
        // The failed frontend's endpoint remains up throughout the failover.
        assert!(client.lookup(id).await?.is_none());
        assert_eq!(
            client
                .inner
                .session
                .lock()
                .await
                .connection
                .as_ref()
                .unwrap()
                .remote_id(),
            healthy.id()
        );
        let packet =
            EndpointInfo::new(endpoint.id()).to_pkarr_signed_packet(endpoint.secret_key(), 60)?;
        client.publish(&packet).await?;
        drop(client);
        n0_future::time::timeout(REQUEST_TIMEOUT, healthy_task)
            .await
            .anyerr()?
            .anyerr()?;
        endpoint.close().await;
        failed.close().await;
        healthy.close().await;
    }
    Ok(())
}

#[tokio::test]
async fn relay_change_publishes_before_retiring_connection() -> Result<()> {
    let server = Endpoint::builder(presets::Minimal)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await?;
    let endpoint = Endpoint::bind(presets::Minimal).await?;
    // Relay-change detection must also work when relays are filtered out of records.
    let provider = IrohAddressLookup::builder([server.addr()])
        .addr_filter(AddrFilter::ip_only())
        .into_address_lookup(&endpoint)?;
    let (observed_tx, mut observed_rx) = tokio::sync::mpsc::channel(3);
    let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn({
        let server = server.clone();
        async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            // Initial publication, same-relay update, and relay change all use
            // the original connection; it is closed only after the third reply.
            for _ in 0..3 {
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                let request =
                    Request::decode(&recv.read_to_end(MAX_REQUEST_SIZE).await.unwrap()).unwrap();
                let Request::Publish(packet) = request else {
                    panic!("expected publication")
                };
                let info = EndpointInfo::from_pkarr_signed_packet(&packet.0).unwrap();
                assert_eq!(info.relay_urls().count(), 0);
                send.write_all(&Response::Published.encode()).await.unwrap();
                send.finish().unwrap();
                observed_tx.send(()).await.unwrap();
            }
            conn.closed().await;
            closed_tx.send(()).unwrap();
            let next = server.accept().await.unwrap().await.unwrap();
            assert_ne!(conn.stable_id(), next.stable_id());
            let (mut send, mut recv) = next.accept_bi().await.unwrap();
            assert!(matches!(
                Request::decode(&recv.read_to_end(MAX_REQUEST_SIZE).await.unwrap()).unwrap(),
                Request::Resolve(_)
            ));
            send.write_all(&Response::Missing.encode()).await.unwrap();
            send.finish().unwrap();
            next.closed().await;
        }
    });
    let mut data = EndpointData::default();
    data.add_relay_url("https://old.invalid".parse()?);
    for update in 0..3 {
        if update == 1 {
            data = data.with_user_data("updated".parse()?);
        }
        if update == 2 {
            data.clear_relay_urls();
            data.add_relay_url("https://new.invalid".parse()?);
        }
        provider.publish(&data);
        assert!(
            n0_future::time::timeout(REQUEST_TIMEOUT, observed_rx.recv())
                .await
                .anyerr()?
                .is_some()
        );
    }
    n0_future::time::timeout(REQUEST_TIMEOUT, closed_rx)
        .await
        .anyerr()?
        .anyerr()?;
    {
        let mut results = provider.resolve(SecretKey::generate().public()).unwrap();
        assert!(
            n0_future::time::timeout(REQUEST_TIMEOUT, results.next())
                .await
                .anyerr()?
                .is_none()
        );
    }
    drop(provider);
    n0_future::time::timeout(REQUEST_TIMEOUT, task)
        .await
        .anyerr()?
        .anyerr()?;
    endpoint.close().await;
    server.close().await;
    Ok(())
}

#[tokio::test]
async fn rejects_invalid_responses() -> Result<()> {
    let key = SecretKey::generate();
    let packet = EndpointInfo::new(key.public()).to_pkarr_signed_packet(&key, 60)?;
    let valid = Response::Record(packet).encode();
    let mut corrupt = valid.clone();
    corrupt[40] ^= 1;
    for response in [
        vec![],
        Response::Published.encode(),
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
                recv.read_to_end(MAX_RESPONSE_SIZE).await.unwrap();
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
