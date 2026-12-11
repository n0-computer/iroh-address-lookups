# Local connection-mode comparison

Run from the repository root:

```sh
cargo run --release --manifest-path bench/connection-modes/Cargo.toml -- --mode persistent --clients 10000
cargo run --release --manifest-path bench/connection-modes/Cargo.toml -- --mode zero-rtt --clients 10000
```

This standalone workspace pins the iroh server TLS session-cache configuration branch. Each client owns a distinct endpoint. The server runs in a separate process with a noop backend; all connections use loopback UDP without relays or public DNS services. Both modes use a server cache of four sessions per client.

Each of six rounds publishes once per client, with at most 128 operations in flight. Persistent connections remain open between rounds. The zero-rtt mode closes connections after each publication, preserving client endpoints and tickets. After the initial handshake round, the output reports early-data acceptance, rejection and missing-ticket handshakes separately. Six rounds exercise ticket replenishment beyond the initial tickets.

The 50 ms post-response/handshake grace is a local benchmark heuristic, not a production ticket-receipt notification. Response latency excludes that grace; sweep duration includes it. Rounds pause three seconds before sampling. The workload is accelerated rather than using real publication intervals.

CSV memory is the median of three macOS `ps` RSS samples from the server process only, excluding client endpoints. RSS includes allocator-retained pages and is not live heap or peak memory. CPU time is server process CPU consumed between samples, including the settling interval. The default provider now prefers the hybrid X25519MLKEM768 key exchange; `--x25519` selects classical-only TLS. Loopback latency is not representative of the internet.

Use `--x25519` to select X25519 on both clients and server instead of the provider default. See [the X25519 comparison](results/x25519.md) for measurements and the CPU profile.

The benchmark now defaults to `--session-store sharded`, using the lookup
crate's `SessionCache` through the custom-store hook. Pass `--session-store
rustls` to reproduce the original cache behavior. Keep the key-exchange flag
and other workload options identical when comparing caches. Older result logs
without a session-store field used rustls's cache.

To compare isolated ticket consumption at 10k, 100k and 1m live entries:

```sh
cargo run --release --manifest-path bench/connection-modes/Cargo.toml --bin session-cache
```

This fills each store with 32-byte keys and 256-byte values, then times 1,000
pseudorandom take-and-reinsert operations. Capacity is twice live occupancy to
avoid sharding skew causing evictions. Initial population and key generation
are excluded from the timed loop. This is a cache scaling test, not a network
throughput measurement.

The pinned iroh session-store branch is based on iroh 1.7 main
(`395220b790`), with the cache patch at `f86c52649c`. This workspace enables
`tls-ring-ml-kem`, so the default provider prefers X25519MLKEM768 and retains
classical fallback. Since both benchmark endpoints use that provider, they can
negotiate the hybrid group. The iroh key-exchange tests verify that default.
`--x25519` restricts both endpoints to X25519 for comparison. Saved results
record their own provider and revision; updating dependencies does not rerun them.

```sh
# PQ-preferring provider, with the sharded session cache:
cargo run --release --manifest-path bench/connection-modes/Cargo.toml -- --mode zero-rtt --clients 10000 --ticket-grace-ms 200
# Same workload, classical-only key exchange:
cargo run --release --manifest-path bench/connection-modes/Cargo.toml -- --mode zero-rtt --clients 10000 --ticket-grace-ms 200 --x25519
```

Use `--idle-observe-secs 120` to sample memory every 15 seconds after the last
round, then close/drop the server endpoint, drop its retained session cache,
and request allocator pressure relief. Diagnostic stages are written to stderr;
normal CSV rows append live and reserved malloc bytes. These allocator columns
use all-zone macOS statistics and are zero (unavailable) on other platforms.
The quiet phase sends no publications; in persistent mode connections remain
open until endpoint shutdown. See [the 10k idle-memory investigation](results/idle-memory-10k.md).

## Continuous paced workloads

`--period-secs 30` schedules each endpoint once every 30 seconds, with arrivals
spread uniformly across the cycle. Publication tasks continue while server
samples are collected. The appended `schedule_p95_us` and `schedule_max_us`
columns measure lateness at the start of an operation, including waiting for
an available concurrency permit. `sweep_ms` in paced mode measures completion
of a cycle relative to its planned start, including ticket grace and delays.
The paced mode does not insert `--settle-secs` between rounds.

`--worker-threads` controls each process's Tokio workers. `--client-port-base`
allocates explicit ports across IPv4 and IPv6 loopback, skipping occupied ports.
This avoids the ephemeral port range limiting a large population. It does not
alter host network settings or file descriptor limits.

On macOS, two generators can fit 100k endpoints under the per-process file limit:

```sh
cargo build --release --manifest-path bench/connection-modes/Cargo.toml --bin lookup-connection-modes
python3 bench/connection-modes/run-multi.py
```

The controller starts one server with four workers and two 50k-client generators
with three workers each. Each generator permits 1,024 concurrent publications;
the 200 ms ticket grace is included in that limit. The generators wait for all
endpoints to be ready and share an absolute start time. Their schedules are
interleaved by 150 microseconds for the default 100k/30-second workload. There
are six cycles: one initial handshake cycle and five resumption cycles.

Separate client CSVs report latency, scheduling delay and handshake outcomes.
Their server-stat columns are zero/unavailable: only the controller's
`*-server.csv` contains shared server memory/CPU measurements. Its CPU counters
are cumulative milliseconds, and elapsed time is measured against the workload
start. Server snapshots can overlap a cycle boundary and are not exact
per-cycle CPU attribution. The controller log also records process RSS/CPU.

The controller stops all test processes on failure, critical macOS memory
pressure, or less than 100 MiB free disk space. Client generators use process
exit after collecting results, avoiding lengthy endpoint shutdown. It uses
macOS `sysctl`/`ps` and requires permission to bind local sockets. No public
DNS or relay service is contacted. Override `--clients`, `--period`, `--rounds`
and `--prefix` for smaller validation runs and distinct output files.
