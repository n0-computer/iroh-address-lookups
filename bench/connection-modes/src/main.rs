//! Local noop-backend comparison; the server runs in a separate process.
use clap::{Parser, ValueEnum};
use iroh::{
    Endpoint, EndpointAddr, EndpointId,
    endpoint::{
        ConnectOptions, Connection, ConnectionState, QuicTransportConfig, ZeroRttStatus, presets,
    },
};
use iroh_dns::pkarr::SignedPacket;
use iroh_endpoint_address_lookup::{
    protocol::{ALPN, MAX_REQUEST_SIZE, MAX_RESPONSE_SIZE, Request, Response},
    server::{Backend, Server, ServerLimits, SessionCache},
};
use n0_error::{Result, StdResultExt};
use std::{
    io::Write,
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt},
    process::Command,
    task::JoinSet,
};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Mode {
    Persistent,
    ZeroRtt,
}
impl Mode {
    fn name(self) -> &'static str {
        match self {
            Self::Persistent => "persistent",
            Self::ZeroRtt => "zero-rtt",
        }
    }
}
#[derive(Debug, Clone, Copy, ValueEnum)]
enum SessionStore {
    Sharded,
    Rustls,
}
impl SessionStore {
    fn name(self) -> &'static str {
        match self {
            Self::Sharded => "sharded",
            Self::Rustls => "rustls",
        }
    }
}
#[derive(Debug, Parser)]
struct Args {
    #[arg(long, value_enum)]
    mode: Mode,
    /// Use X25519 instead of the crypto provider's default key-exchange ordering.
    #[arg(long)]
    x25519: bool,
    /// Server TLS session-store implementation.
    #[arg(long, value_enum, default_value_t = SessionStore::Sharded)]
    session_store: SessionStore,
    #[arg(long, default_value_t = 10_000)]
    clients: usize,
    #[arg(long, default_value_t = 6)]
    rounds: usize,
    #[arg(long, default_value_t = 128)]
    concurrency: usize,
    /// Fixed start-to-start sweep period; zero retains unpaced operation.
    #[arg(long, default_value_t = 0)]
    period_secs: u64,
    /// Runtime workers per process (client and server).
    #[arg(long, default_value_t = 2)]
    worker_threads: usize,
    /// Explicit client ports, alternating IPv4/IPv6 loopback, for large populations.
    #[arg(long)]
    client_port_base: Option<u16>,
    /// Pause after each complete publication sweep, before sampling memory.
    #[arg(long, default_value_t = 3)]
    settle_secs: u64,
    /// Observe idle memory, then release the endpoint and session cache separately.
    #[arg(long, default_value_t = 0)]
    idle_observe_secs: u64,
    /// Minimum post-response/handshake grace for ticket renewal (local benchmark only).
    #[arg(long, default_value_t = 50)]
    ticket_grace_ms: u64,
    /// Defaults to four sessions per client, in both modes.
    #[arg(long)]
    server_sessions: Option<usize>,
    /// Connect to an externally managed server: "ID IPv4:port [IPv6]:port".
    #[arg(long)]
    remote_server: Option<String>,
    /// Wait on stdin for a Unix-millisecond start time after preparing endpoints.
    #[arg(long)]
    start_gate: bool,
    /// Offset this generator's scheduled arrivals, for interleaved generators.
    #[arg(long, default_value_t = 0)]
    phase_offset_us: u64,
    /// Benchmark process teardown without individually closing client endpoints.
    #[arg(long)]
    hard_exit: bool,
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
#[derive(Debug)]
struct Peer {
    endpoint: Endpoint,
    conn: Option<Connection>,
}
#[derive(Debug, Default)]
struct Counts {
    full: usize,
    accepted: usize,
    rejected: usize,
    reused: usize,
}
#[derive(Debug, Default)]
struct ProcessStats {
    heap_live: usize,
    heap_reserved: usize,
    rss_kib: i64,
    cpu_ms: u64,
}

fn main() -> Result<()> {
    let args = Args::parse();
    if args.clients == 0
        || args.rounds < 2
        || !(1..=4096).contains(&args.concurrency)
        || args.worker_threads == 0
    {
        return Err(
            "require clients > 0, rounds >= 2 and concurrency in 1..=4096 and workers > 0".into(),
        );
    }
    if let Some(base) = args.client_port_base {
        if usize::from(base) + (args.clients - 1) / 2 > u16::MAX as usize {
            return Err("client port range exceeds 65535".into());
        }
    }
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(args.worker_threads)
        .enable_all()
        .build()?
        .block_on(run(args))
}
async fn run(args: Args) -> Result<()> {
    if args.server {
        return server(&args).await;
    }
    match measure(&args).await {
        Ok(()) => {
            if args.hard_exit {
                std::io::stdout().flush()?;
                std::process::exit(0);
            }
            Ok(())
        }
        Err(err) => {
            // measure has dropped its kill-on-drop server child. Avoid waiting
            // for runtime teardown of thousands of client endpoints on failure.
            eprintln!("Error: {err:?}");
            std::process::exit(1);
        }
    }
}
#[allow(
    deprecated,
    reason = "This benchmark deliberately compares classical ring key exchanges."
)]
fn endpoint_builder(x25519: bool) -> iroh::endpoint::Builder {
    let mut builder = Endpoint::builder(presets::Minimal);
    if x25519 {
        let mut provider = rustls::crypto::ring::default_provider();
        provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
        builder = builder.crypto_provider(Arc::new(provider));
    }
    builder
}
async fn server(args: &Args) -> Result<()> {
    let capacity = args.server_sessions.unwrap_or(args.clients * 4);
    let storage: Arc<dyn rustls::server::StoresServerSessions> = match args.session_store {
        SessionStore::Sharded => Arc::new(SessionCache::new(capacity)),
        SessionStore::Rustls if capacity == 0 => {
            Arc::new(rustls::server::NoServerSessionStorage {})
        }
        SessionStore::Rustls => rustls::server::ServerSessionMemoryCache::new(capacity),
    };
    let endpoint = endpoint_builder(args.x25519)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")?
        .bind_addr("[::1]:0")?
        .server_session_storage(storage.clone())
        .transport_config(Server::transport_config())
        .bind()
        .await?;
    let addrs = endpoint.bound_sockets();
    let limits = Arc::new(ServerLimits::new(args.clients + 256, 256)?);
    let backend = Arc::new(EmptyBackend);
    let server = match args.mode {
        Mode::Persistent => Server::spawn(endpoint, backend, limits)?,
        Mode::ZeroRtt => Server::spawn_0rtt(endpoint, backend, limits)?,
    };
    println!("{} {} {}", server.addr().id, addrs[0], addrs[1]);
    std::io::stdout().flush()?;
    let mut server = Some(server);
    let mut storage = Some(storage);
    let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    while let Some(command) = lines.next_line().await? {
        match command.as_str() {
            "sample" => {}
            "close-endpoint" => {
                if let Some(server) = server.take() {
                    server.shutdown().await?;
                }
            }
            "drop-cache" => {
                drop(storage.take());
            }
            "relieve" => allocator_relief(),
            _ => return Err("unknown diagnostic command".into()),
        }
        let stats = sample(std::process::id(), 0).await?;
        println!(
            "{} {} {} {}",
            stats.rss_kib, stats.cpu_ms, stats.heap_live, stats.heap_reserved
        );
        std::io::stdout().flush()?;
    }
    if let Some(server) = server {
        server.shutdown().await?;
    }
    Ok(())
}

// Benchmark-only process allocator accounting. RSS also includes non-malloc mappings.
#[cfg(target_os = "macos")]
mod allocator {
    #[repr(C)]
    #[derive(Default)]
    struct Statistics {
        blocks_in_use: std::ffi::c_uint,
        size_in_use: usize,
        max_size_in_use: usize,
        size_allocated: usize,
    }
    unsafe extern "C" {
        fn malloc_zone_statistics(zone: *mut std::ffi::c_void, stats: *mut Statistics);
        fn malloc_zone_pressure_relief(zone: *mut std::ffi::c_void, goal: usize) -> usize;
    }
    pub fn stats() -> (usize, usize) {
        let mut stats = Statistics::default();
        // SAFETY: null selects all zones; stats has the SDK's malloc_statistics_t layout.
        unsafe {
            malloc_zone_statistics(std::ptr::null_mut(), &mut stats);
        }
        (stats.size_in_use, stats.size_allocated)
    }
    pub fn relief() {
        // SAFETY: null selects all zones; zero requests maximal unused-page relief.
        unsafe {
            malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }
}
fn allocator_stats() -> (usize, usize) {
    #[cfg(target_os = "macos")]
    {
        allocator::stats()
    }
    #[cfg(not(target_os = "macos"))]
    {
        (0, 0)
    }
}
fn allocator_relief() {
    #[cfg(target_os = "macos")]
    allocator::relief();
}

fn transport() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .stream_receive_window((MAX_RESPONSE_SIZE as u32).into())
        .receive_window((MAX_RESPONSE_SIZE as u32).into())
        .send_window(MAX_REQUEST_SIZE as u64)
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0)
        .keep_alive_interval(Duration::from_secs(15))
        .build()
}
async fn exchange<S: ConnectionState>(
    conn: &Connection<S>,
    request: &[u8],
    start: Instant,
) -> Result<u64> {
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    send.write_all(request).await.anyerr()?;
    send.finish().anyerr()?;
    if !matches!(
        Response::decode(&recv.read_to_end(MAX_RESPONSE_SIZE).await.anyerr()?)?,
        Response::Published
    ) {
        return Err("publication was not accepted".into());
    }
    Ok(start.elapsed().as_micros() as u64)
}
async fn publish(
    mut peer: Peer,
    addr: EndpointAddr,
    mode: Mode,
    grace: Duration,
) -> Result<(Peer, u64, Counts)> {
    let packet = SignedPacket::from_txt_strings(
        peer.endpoint.secret_key(),
        "_iroh",
        ["relay=https://relay.invalid"],
        30,
    )?;
    let request = Request::Publish(packet.into()).encode();
    let start = Instant::now();
    let mut counts = Counts::default();
    let (conn, latency) = if let Some(conn) = peer.conn.take() {
        counts.reused = 1;
        let latency = exchange(&conn, &request, start).await?;
        (conn, latency)
    } else {
        let connecting = peer
            .endpoint
            .connect_with_opts(
                addr,
                ALPN,
                ConnectOptions::new().with_transport_config(transport()),
            )
            .await?;
        match mode {
            Mode::Persistent => {
                counts.full = 1;
                let conn = connecting.await?;
                let latency = exchange(&conn, &request, start).await?;
                (conn, latency)
            }
            Mode::ZeroRtt => match connecting.into_0rtt() {
                Ok(early) => {
                    // Read the early response concurrently with completing the handshake.
                    let (response, status) = tokio::join!(
                        exchange(&early, &request, start),
                        early.handshake_completed()
                    );
                    match status? {
                        ZeroRttStatus::Accepted(conn) => {
                            counts.accepted = 1;
                            (conn, response?)
                        }
                        ZeroRttStatus::Rejected(conn) => {
                            counts.rejected = 1;
                            let latency = exchange(&conn, &request, start).await?;
                            (conn, latency)
                        }
                    }
                }
                Err(connecting) => {
                    counts.full = 1;
                    let conn = connecting.await?;
                    let latency = exchange(&conn, &request, start).await?;
                    (conn, latency)
                }
            },
        }
    };
    match mode {
        Mode::Persistent => peer.conn = Some(conn),
        Mode::ZeroRtt => {
            // Client handshake completion does not mean NewSessionTicket arrived.
            // This local grace is deliberately separate from response latency.
            tokio::time::sleep(grace).await;
            conn.close(0u32.into(), b"publication complete");
        }
    }
    Ok((peer, latency, counts))
}
async fn process_stats(pid: u32) -> Result<ProcessStats> {
    let output = Command::new("ps")
        .args(["-o", "rss=,time=", "-p", &pid.to_string()])
        .output()
        .await?;
    if !output.status.success() {
        return Err("ps failed".into());
    }
    let output = String::from_utf8(output.stdout).anyerr()?;
    let mut fields = output.split_whitespace();
    let rss_kib = fields.next().ok_or("missing RSS")?.parse().anyerr()?;
    let mut cpu_secs = 0.0;
    for component in fields.next().ok_or("missing CPU time")?.split(':') {
        cpu_secs = cpu_secs * 60.0 + component.parse::<f64>().anyerr()?;
    }
    let (heap_live, heap_reserved) = allocator_stats();
    Ok(ProcessStats {
        heap_live,
        heap_reserved,
        rss_kib,
        cpu_ms: (cpu_secs * 1000.0).round() as u64,
    })
}
async fn sample(pid: u32, pause: u64) -> Result<ProcessStats> {
    tokio::time::sleep(Duration::from_secs(pause)).await;
    let mut rss = Vec::new();
    let mut cpu_ms = 0;
    for _ in 0..3 {
        let stats = process_stats(pid).await?;
        rss.push(stats.rss_kib);
        cpu_ms = stats.cpu_ms;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    rss.sort_unstable();
    let (heap_live, heap_reserved) = allocator_stats();
    Ok(ProcessStats {
        heap_live,
        heap_reserved,
        rss_kib: rss[1],
        cpu_ms,
    })
}
async fn measure(args: &Args) -> Result<()> {
    let sessions = args.server_sessions.unwrap_or(args.clients * 4);
    eprintln!(
        "mode={} clients={} rounds={} concurrency={} server_sessions={} ticket_grace_ms={}",
        args.mode.name(),
        args.clients,
        args.rounds,
        args.concurrency,
        sessions,
        args.ticket_grace_ms
    );
    eprintln!(
        "key_exchange={}",
        if args.x25519 {
            "X25519"
        } else {
            "provider-default"
        }
    );
    eprintln!(
        "session_store={} period_secs={} workers={} client_port_base={:?}",
        args.session_store.name(),
        args.period_secs,
        args.worker_threads,
        args.client_port_base
    );
    let (mut child, mut stdin, mut stdout, ready) = if let Some(addr) = &args.remote_server {
        (None, None, None, addr.clone())
    } else {
        let mut command = Command::new(std::env::current_exe()?);
        command.args([
            "--session-store",
            args.session_store.name(),
            "--worker-threads",
            &args.worker_threads.to_string(),
        ]);
        if args.x25519 {
            command.arg("--x25519");
        }
        let mut child = command
            .args([
                "--server",
                "--mode",
                args.mode.name(),
                "--clients",
                &args.clients.to_string(),
                "--server-sessions",
                &sessions.to_string(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()?;
        let stdin = child.stdin.take().ok_or("missing stdin")?;
        let mut stdout = tokio::io::BufReader::new(child.stdout.take().ok_or("missing stdout")?);
        let mut ready = String::new();
        tokio::time::timeout(Duration::from_secs(15), stdout.read_line(&mut ready))
            .await
            .anyerr()??;
        (Some(child), Some(stdin), Some(stdout), ready)
    };
    let mut fields = ready.split_whitespace();
    let id = fields.next().ok_or("missing server ID")?.parse()?;
    let mut server = EndpointAddr::new(id);
    for addr in fields {
        server = server.with_ip_addr(addr.parse().anyerr()?);
    }
    let baseline = remote_sample(&mut stdin, &mut stdout, args.settle_secs).await?;
    println!(
        "round,mode,clients,server_rss_kib,growth_kib,cpu_ms_since_previous_sample,sweep_ms,p50_us,p95_us,no_ticket_handshakes,early_accepted,early_rejected,reused,heap_live_bytes,heap_reserved_bytes,schedule_p95_us,schedule_max_us"
    );
    println!(
        "baseline,{},0,{},0,0,0,0,0,0,0,0,0,{},{},0,0",
        args.mode.name(),
        baseline.rss_kib,
        baseline.heap_live,
        baseline.heap_reserved
    );
    let mut peers = Vec::new();
    let mut setup = JoinSet::new();
    let mut created = 0;
    let next_port = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    while created < args.clients || !setup.is_empty() {
        while created < args.clients && setup.len() < 64 {
            let x25519 = args.x25519;
            let base = args.client_port_base;
            let next_port = next_port.clone();
            setup.spawn(async move {
                loop {
                    let bind = if let Some(base) = base {
                        let n = next_port.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let port = usize::from(base) + n / 2;
                        if port > u16::MAX as usize {
                            return Err("exhausted loopback ports".into());
                        }
                        if n % 2 == 0 {
                            format!("127.0.0.1:{port}")
                        } else {
                            format!("[::1]:{port}")
                        }
                    } else {
                        "127.0.0.1:0".to_owned()
                    };
                    match endpoint_builder(x25519)
                        .clear_ip_transports()
                        .bind_addr(bind)?
                        .bind()
                        .await
                    {
                        Ok(endpoint) => {
                            return Ok::<_, n0_error::AnyError>(Peer {
                                endpoint,
                                conn: None,
                            });
                        }
                        // Allocate another explicit port if another local application owns it.
                        Err(iroh::endpoint::BindError::Sockets { source, .. })
                            if base.is_some() && source.kind() == std::io::ErrorKind::AddrInUse =>
                        {
                            continue;
                        }
                        Err(err) => return Err(err.into()),
                    }
                }
            });
            created += 1;
        }
        if let Some(peer) = setup.join_next().await {
            peers.push(peer.anyerr()??);
            if peers.len() % 1000 == 0 {
                eprintln!("created {} clients", peers.len());
            }
        }
    }
    let scheduled_start = if args.start_gate {
        eprintln!("READY clients={}", peers.len());
        let mut line = String::new();
        tokio::io::BufReader::new(tokio::io::stdin())
            .read_line(&mut line)
            .await?;
        let millis: u64 = line.trim().parse().anyerr()?;
        let wall = std::time::UNIX_EPOCH + Duration::from_millis(millis);
        let delay = wall.duration_since(std::time::SystemTime::now()).anyerr()?;
        Instant::now() + delay + Duration::from_micros(args.phase_offset_us)
    } else {
        Instant::now() + Duration::from_secs(5)
    };
    if args.period_secs > 0 {
        peers = paced(
            args,
            peers,
            &server,
            &baseline,
            &mut stdin,
            &mut stdout,
            scheduled_start,
        )
        .await?;
    } else {
        let schedule_start = Instant::now();
        let mut previous_cpu = baseline.cpu_ms;
        for round in 0..args.rounds {
            let start = Instant::now();
            let mut pending = peers.into_iter().enumerate();
            let mut schedule_delays = Vec::new();
            let mut jobs = JoinSet::new();
            let mut next = Vec::new();
            let mut latencies = Vec::new();
            let mut counts = Counts::default();
            loop {
                while jobs.len() < args.concurrency {
                    let Some((index, peer)) = pending.next() else {
                        break;
                    };
                    let addr = server.clone();
                    let mode = args.mode;
                    let grace = Duration::from_millis(args.ticket_grace_ms);
                    let due = (args.period_secs > 0).then(|| {
                        schedule_start
                            + Duration::from_secs(args.period_secs * round as u64)
                            + Duration::from_secs_f64(
                                args.period_secs as f64 * index as f64 / args.clients as f64,
                            )
                    });
                    jobs.spawn(async move {
                        let delay = if let Some(due) = due {
                            tokio::time::sleep_until(due.into()).await;
                            due.elapsed().as_micros() as u64
                        } else {
                            0
                        };
                        let result = tokio::time::timeout(
                            Duration::from_secs(30),
                            publish(peer, addr, mode, grace),
                        )
                        .await
                        .anyerr()??;
                        Ok::<_, n0_error::AnyError>((index, delay, result))
                    });
                }
                let Some(result) = jobs.join_next().await else {
                    break;
                };
                let (index, delay, (peer, latency, c)) = result.anyerr()??;
                next.push((index, peer));
                schedule_delays.push(delay);
                if next.len() % 1000 == 0 {
                    eprintln!("round {round}: {} publications completed", next.len());
                }
                latencies.push(latency);
                counts.full += c.full;
                counts.accepted += c.accepted;
                counts.rejected += c.rejected;
                counts.reused += c.reused;
            }
            next.sort_unstable_by_key(|(index, _)| *index);
            peers = next.into_iter().map(|(_, peer)| peer).collect();
            schedule_delays.sort_unstable();
            let sweep_ms = start.elapsed().as_millis();
            eprintln!("completed publication round {round}; sampling server");
            let stats = remote_sample(&mut stdin, &mut stdout, args.settle_secs).await?;
            if peers
                .iter()
                .filter_map(|p| p.conn.as_ref())
                .any(|c| c.close_reason().is_some())
            {
                return Err("a persistent connection closed before sampling".into());
            }
            latencies.sort_unstable();
            println!(
                "{round},{},{},{},{},{},{sweep_ms},{},{},{},{},{},{},{},{},{},{}",
                args.mode.name(),
                peers.len(),
                stats.rss_kib,
                stats.rss_kib - baseline.rss_kib,
                stats.cpu_ms - previous_cpu,
                latencies[latencies.len() / 2],
                latencies[latencies.len() * 95 / 100],
                counts.full,
                counts.accepted,
                counts.rejected,
                counts.reused,
                stats.heap_live,
                stats.heap_reserved,
                schedule_delays[schedule_delays.len() * 95 / 100],
                schedule_delays[schedule_delays.len() - 1]
            );
            previous_cpu = stats.cpu_ms;
        }
    }
    if args.idle_observe_secs > 0 {
        let start = Instant::now();
        let mut elapsed = 0;
        while elapsed < args.idle_observe_secs {
            let pause = (args.idle_observe_secs - elapsed).min(15);
            let stats = remote_sample(&mut stdin, &mut stdout, pause).await?;
            elapsed += pause;
            eprintln!(
                "memory,idle-{:.1}s,rss_kib={},heap_live_bytes={},heap_reserved_bytes={}",
                start.elapsed().as_secs_f64(),
                stats.rss_kib,
                stats.heap_live,
                stats.heap_reserved
            );
        }
        for command in ["close-endpoint", "drop-cache", "relieve"] {
            let stats = remote_command(&mut stdin, &mut stdout, command).await?;
            eprintln!(
                "memory,{command},rss_kib={},heap_live_bytes={},heap_reserved_bytes={}",
                stats.rss_kib, stats.heap_live, stats.heap_reserved
            );
        }
    }
    drop(stdin);
    if let Some(child) = child.as_mut() {
        let status = tokio::time::timeout(Duration::from_secs(30), child.wait())
            .await
            .anyerr()??;
        if !status.success() {
            return Err("server failed".into());
        }
    }
    if args.hard_exit {
        return Ok(());
    }
    let mut tasks = JoinSet::new();
    for peer in peers {
        tasks.spawn(async move { peer.endpoint.close().await });
    }
    while let Some(result) = tasks.join_next().await {
        result.anyerr()?;
    }
    Ok(())
}

/// Each peer owns its schedule so sampling and round boundaries never pause arrivals.
async fn paced(
    args: &Args,
    peers: Vec<Peer>,
    server: &EndpointAddr,
    baseline: &ProcessStats,
    stdin: &mut Option<tokio::process::ChildStdin>,
    stdout: &mut Option<tokio::io::BufReader<tokio::process::ChildStdout>>,
    start: Instant,
) -> Result<Vec<Peer>> {
    let permits = Arc::new(tokio::sync::Semaphore::new(args.concurrency));
    let (tx, mut rx) = tokio::sync::mpsc::channel(4096);
    let mut tasks = JoinSet::new();
    for (index, mut peer) in peers.into_iter().enumerate() {
        let tx = tx.clone();
        let permits = permits.clone();
        let addr = server.clone();
        let period = args.period_secs;
        let rounds = args.rounds;
        let clients = args.clients;
        let mode = args.mode;
        let grace = Duration::from_millis(args.ticket_grace_ms);
        tasks.spawn(async move {
            for round in 0..rounds {
                let due = start
                    + Duration::from_secs(period * round as u64)
                    + Duration::from_secs_f64(period as f64 * index as f64 / clients as f64);
                tokio::time::sleep_until(due.into()).await;
                let permit = permits.acquire().await.anyerr()?;
                let delay = due.elapsed().as_micros() as u64;
                let result = tokio::time::timeout(
                    Duration::from_secs(30),
                    publish(peer, addr.clone(), mode, grace),
                )
                .await;
                let result = match result {
                    Ok(result) => result,
                    Err(err) => Err(err).anyerr(),
                };
                drop(permit);
                match result {
                    Ok((next, latency, counts)) => {
                        peer = next;
                        tx.send(Ok((round, latency, delay, counts)))
                            .await
                            .anyerr()?;
                    }
                    Err(err) => {
                        tx.send(Err(err)).await.anyerr()?;
                        return Err("publication failed".into());
                    }
                }
            }
            Ok::<_, n0_error::AnyError>(peer)
        });
    }
    drop(tx);
    let mut latencies: Vec<Vec<u64>> = (0..args.rounds).map(|_| Vec::new()).collect();
    let mut delays: Vec<Vec<u64>> = (0..args.rounds).map(|_| Vec::new()).collect();
    let mut counts: Vec<Counts> = (0..args.rounds).map(|_| Counts::default()).collect();
    let mut previous_cpu = baseline.cpu_ms;
    while let Some(result) = rx.recv().await {
        let (round, latency, delay, c) = result?;
        latencies[round].push(latency);
        delays[round].push(delay);
        let count = &mut counts[round];
        count.full += c.full;
        count.accepted += c.accepted;
        count.rejected += c.rejected;
        count.reused += c.reused;
        let done = latencies[round].len();
        if done % 10000 == 0 {
            eprintln!("round {round}: {done} publications completed");
        }
        if done == args.clients {
            let sweep_ms = start
                .elapsed()
                .as_millis()
                .saturating_sub(u128::from(args.period_secs) * 1000 * round as u128);
            let stats = remote_sample(stdin, stdout, 0).await?;
            latencies[round].sort_unstable();
            delays[round].sort_unstable();
            println!(
                "{round},{},{},{},{},{},{sweep_ms},{},{},{},{},{},{},{},{},{},{}",
                args.mode.name(),
                args.clients,
                stats.rss_kib,
                stats.rss_kib - baseline.rss_kib,
                stats.cpu_ms - previous_cpu,
                latencies[round][args.clients / 2],
                latencies[round][args.clients * 95 / 100],
                count.full,
                count.accepted,
                count.rejected,
                count.reused,
                stats.heap_live,
                stats.heap_reserved,
                delays[round][args.clients * 95 / 100],
                delays[round][args.clients - 1]
            );
            previous_cpu = stats.cpu_ms;
        }
    }
    let mut peers = Vec::new();
    while let Some(peer) = tasks.join_next().await {
        peers.push(peer.anyerr()??);
    }
    if peers.len() != args.clients || latencies.iter().any(|round| round.len() != args.clients) {
        return Err("incomplete paced workload".into());
    }
    Ok(peers)
}

async fn remote_sample(
    stdin: &mut Option<tokio::process::ChildStdin>,
    stdout: &mut Option<tokio::io::BufReader<tokio::process::ChildStdout>>,
    pause: u64,
) -> Result<ProcessStats> {
    tokio::time::sleep(Duration::from_secs(pause)).await;
    remote_command(stdin, stdout, "sample").await
}
async fn remote_command(
    stdin: &mut Option<tokio::process::ChildStdin>,
    stdout: &mut Option<tokio::io::BufReader<tokio::process::ChildStdout>>,
    command: &str,
) -> Result<ProcessStats> {
    let (Some(stdin), Some(stdout)) = (stdin.as_mut(), stdout.as_mut()) else {
        return Ok(ProcessStats::default());
    };
    stdin.write_all(format!("{command}\n").as_bytes()).await?;
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(30), stdout.read_line(&mut line))
        .await
        .anyerr()??;
    let mut fields = line.split_whitespace();
    Ok(ProcessStats {
        rss_kib: fields.next().ok_or("missing RSS")?.parse().anyerr()?,
        cpu_ms: fields.next().ok_or("missing CPU")?.parse().anyerr()?,
        heap_live: fields.next().ok_or("missing live heap")?.parse().anyerr()?,
        heap_reserved: fields
            .next()
            .ok_or("missing reserved heap")?
            .parse()
            .anyerr()?,
    })
}
