# Sharded session cache — 2026-12-10

The iroh branch now accepts `Arc<dyn rustls::server::StoresServerSessions>` through
`Builder::server_session_storage`. Commit:
[ab1dd42afa](https://github.com/n0-computer/iroh/commit/ab1dd42afadf84affdb35a0fa40d33ac7edfbcbf).
The default is still rustls's 256-entry store; the capacity setter remains supported.
The custom store survives ALPN changes. No PR was opened.

The lookup server crate exports `server::SessionCache`: up to 64 independently
locked LRU shards, expected O(1) consumption, bounded total ticket capacity,
lazy allocation and atomic single-use consumption. Shard occupancy may cause
earlier eviction than a single globally shared LRU. The regular CLI remains
compatible with released iroh; the standalone benchmark installs the custom
cache through the pinned iroh branch.

## Isolated cache scaling

32-byte keys, 256-byte values, 1,000 pseudorandom consume-and-reinsert operations.
Capacity is twice live occupancy, to avoid shard-skew eviction. Initial population
is excluded. Single-threaded release build; no TLS or network traffic.

| Live tickets | Rustls cache | Sharded cache |
| ---: | ---: | ---: |
| 10,000 | 9.396 µs | 0.255 µs |
| 100,000 | 275.293 µs | 0.439 µs |
| 1,000,000 | 4,593.868 µs | 0.773 µs |

These are times per consume-and-reinsert pair, not handshake rates. They demonstrate
the cost of rustls's linear ticket removal and avoid extrapolating the small cache
result to a million stored tickets.

## Connection workload

Same 10,000 loopback clients, noop backend, X25519, 40,000 cache slots, concurrency
128, 200 ms ticket grace and three-second settling interval as the prior comparison.
All six rounds completed. All 50,000 reconnects accepted early data, with no
missing-ticket handshakes or early-data rejections.

Mean server CPU per 10,000 resumed publications: **8.236 seconds**,
or **1,214 publications per CPU-second**, compared with 9.294 seconds
with rustls's cache in the earlier X25519 run. Final RSS:
**236.9 MiB**.
CPU includes background work and settling. This is one local run per configuration,
not a maximum-throughput or million-client network test. Earlier intermittent
timeouts have not been independently diagnosed by this cache change.

## Validation and remote-main inspection

Six iroh 0-RTT tests pass, including custom-store installation, ALPN preservation,
and setter precedence. Four cache tests pass: bounded/LRU eviction, disabled and
replacement behavior, concurrent single-use consumption, and poisoned-shard failure.

Freshly fetched remote `main` was `803dbc044d9e03054bc552b784d15f64bcabc534`.
PQ support is available through the existing `pq-only-key-exchange` and
`prefer-pq-key-exchange` examples, configuring AWS-LC and X25519MLKEM768 explicitly.
The default feature set still includes `tls-ring`, so the default PQ switch is
**not in this revision**. No rebase or PQ configuration changes were made.
