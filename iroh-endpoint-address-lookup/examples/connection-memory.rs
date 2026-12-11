//! Measure the lookup server's resident memory with distinct, idle direct peers.
//! The coordinator owns all clients; only the child server's RSS is sampled.
use std::{io::Write, process::Stdio, sync::Arc, time::Duration};

use clap::Parser;
use iroh::{
    Endpoint, EndpointAddr, EndpointId,
    endpoint::{ConnectOptions, Connection, QuicTransportConfig, presets},
};
use iroh_dns::pkarr::SignedPacket;
use iroh_endpoint_address_lookup::{
    protocol::{ALPN, MAX_REQUEST_SIZE, MAX_RESPONSE_SIZE, REQUEST_TIMEOUT, Request, Response},
    server::{Backend, Server, ServerLimits},
};
use n0_error::{Result, StdResultExt};
use tokio::{io::AsyncBufReadExt, process::Command, task::JoinSet};

#[derive(Debug, Parser)]
#[command(about = "Measure idle lookup-server RSS on macOS/Linux (requires ps)")]
struct Args {
    /// Total number of distinct connected peers, including warmup peers.
    #[arg(long, default_value_t = 1000)]
    connections: usize,
    /// Measure at multiples of this many connections.
    #[arg(long, default_value_t = 250)]
    step: usize,
    /// Keep these peers connected to warm code paths before taking the baseline.
    #[arg(long, default_value_t = 32)]
    warmup: usize,
    /// Quiet time before each RSS measurement.
    #[arg(long, default_value_t = 3)]
    settle_secs: u64,
    #[arg(long, hide = true)]
    server: bool,
}

#[derive(Debug)]
struct EmptyBackend;
impl Backend for EmptyBackend {
    async fn resolve(&self, _: EndpointId) -> Result<Option<SignedPacket>> {
        Ok(None)
    }
    async fn publish(&self, _: SignedPacket) -> Result<()> {
        Ok(())
    }
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let args = Args::parse();
    if args.connections <= args.warmup || args.warmup == 0 || args.step == 0 {
        return Err("require connections > warmup > 0 and step > 0".into());
    }
    if args.server {
        return run_server(&args).await;
    }
    measure(&args).await
}

async fn run_server(args: &Args) -> Result<()> {
    let endpoint = Endpoint::builder(presets::Minimal)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")?
        .transport_config(Server::transport_config())
        .bind()
        .await?;
    let addr = endpoint.bound_sockets()[0];
    let server = Server::spawn(
        endpoint,
        Arc::new(EmptyBackend),
        Arc::new(ServerLimits::new(args.connections, 256)?),
    )?;
    println!("{} {addr}", server.addr().id);
    std::io::stdout().flush()?;
    // EOF from the parent requests shutdown. The parent also kills the child
    // on errors, so a failed benchmark cannot leave a server running.
    let mut line = String::new();
    tokio::io::BufReader::new(tokio::io::stdin())
        .read_line(&mut line)
        .await?;
    server.shutdown().await
}

async fn connect_peer(server: EndpointAddr) -> Result<(Endpoint, Connection)> {
    let endpoint = Endpoint::builder(presets::Minimal)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")?
        .bind()
        .await?;
    // Match the production lookup client's per-connection transport settings.
    // Keep a Connection handle here so sampling can detect disconnected peers
    // instead of silently reconnecting them through Client::lookup.
    let transport = QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .stream_receive_window((MAX_RESPONSE_SIZE as u32).into())
        .receive_window((MAX_RESPONSE_SIZE as u32).into())
        .send_window(MAX_REQUEST_SIZE as u64)
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0)
        .keep_alive_interval(Duration::from_secs(15))
        .build();
    let result = tokio::time::timeout(REQUEST_TIMEOUT, async {
        let conn = endpoint
            .connect_with_opts(
                server,
                ALPN,
                ConnectOptions::new().with_transport_config(transport),
            )
            .await?
            .await?;
        let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
        send.write_all(&Request::Resolve(endpoint.id()).encode())
            .await
            .anyerr()?;
        send.finish().anyerr()?;
        if !matches!(
            Response::decode(&recv.read_to_end(MAX_RESPONSE_SIZE).await.anyerr()?)?,
            Response::Missing
        ) {
            return Err("unexpected lookup response".into());
        }
        Ok::<_, n0_error::AnyError>(conn)
    })
    .await
    .anyerr()
    .and_then(|result| result);
    match result {
        Ok(conn) => Ok((endpoint, conn)),
        Err(err) => {
            endpoint.close().await;
            Err(err)
        }
    }
}

async fn rss_kib(pid: u32) -> Result<i64> {
    // ps reports resident set size in KiB on both Linux and macOS.
    let output = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .await?;
    if !output.status.success() {
        return Err("ps failed to read server RSS".into());
    }
    String::from_utf8(output.stdout)
        .anyerr()?
        .trim()
        .parse()
        .anyerr()
}

async fn sample(pid: u32, peers: &[(Endpoint, Connection)], settle_secs: u64) -> Result<i64> {
    tokio::time::sleep(Duration::from_secs(settle_secs)).await;
    let mut samples = Vec::new();
    for _ in 0..3 {
        if peers.iter().any(|(_, conn)| conn.close_reason().is_some()) {
            return Err("a peer disconnected before measurement".into());
        }
        samples.push(rss_kib(pid).await?);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    samples.sort_unstable();
    Ok(samples[1])
}

async fn measure(args: &Args) -> Result<()> {
    let mut child = Command::new(std::env::current_exe()?)
        .args([
            "--server",
            "--connections",
            &args.connections.to_string(),
            "--warmup",
            &args.warmup.to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()?;
    let pid = child.id().ok_or("server did not start")?;
    let mut stdout = tokio::io::BufReader::new(child.stdout.take().ok_or("missing server stdout")?);
    let mut ready = String::new();
    tokio::time::timeout(REQUEST_TIMEOUT, stdout.read_line(&mut ready))
        .await
        .anyerr()??;
    let (id, addr) = ready
        .trim()
        .split_once(' ')
        .ok_or("invalid server readiness message")?;
    let server = EndpointAddr::new(id.parse()?).with_ip_addr(addr.parse().anyerr()?);
    println!("phase,connections,server_rss_kib,growth_since_warmup_kib,kib_per_added_connection");
    println!("startup,0,{},,", sample(pid, &[], args.settle_secs).await?);
    let mut peers = Vec::new();
    let mut baseline = None;
    let mut checkpoints: Vec<_> = (args.step..=args.connections)
        .step_by(args.step)
        .filter(|&n| n > args.warmup)
        .collect();
    checkpoints.extend([args.warmup, args.connections]);
    checkpoints.sort_unstable();
    checkpoints.dedup();
    for target in checkpoints {
        while peers.len() < target {
            let mut tasks = JoinSet::new();
            for _ in 0..(target - peers.len()).min(16) {
                tasks.spawn(connect_peer(server.clone()));
            }
            while let Some(peer) = tasks.join_next().await {
                peers.push(peer.anyerr()??);
            }
        }
        let rss = sample(pid, &peers, args.settle_secs).await?;
        if let Some(baseline) = baseline {
            let growth = rss - baseline;
            let per_connection = growth as f64 / (target - args.warmup) as f64;
            println!("idle,{target},{rss},{growth},{per_connection:.2}");
        } else {
            baseline = Some(rss);
            println!("warmup,{target},{rss},0,");
        }
    }
    // Closing endpoints is explicit in iroh. Shut down the server first, then
    // release all clients concurrently to avoid serial QUIC draining delays.
    drop(child.stdin.take());
    let status = tokio::time::timeout(REQUEST_TIMEOUT, child.wait())
        .await
        .anyerr()??;
    let mut tasks = JoinSet::new();
    for (endpoint, _) in peers {
        tasks.spawn(async move { endpoint.close().await });
    }
    while let Some(result) = tasks.join_next().await {
        result.anyerr()?;
    }
    if !status.success() {
        return Err("server exited unsuccessfully".into());
    }
    Ok(())
}
