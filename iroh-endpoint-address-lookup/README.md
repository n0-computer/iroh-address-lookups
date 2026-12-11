# iroh-endpoint-address-lookup

Publish and resolve signed endpoint records over one persistent iroh connection.
The provider uses the application's main endpoint. The standalone frontend forwards
GET/PUT requests to an existing HTTPS pkarr server: no iroh-dns-server changes are
needed. Other backend adapters can implement the same `Backend` trait.

## Features

- Protocol types and codec are always available, including with `--no-default-features`.
- `client` is enabled by default: `IrohAddressLookup` and one-shot `lookup`/`publish` helpers.
- `irpc` is disabled by default: adds irpc service/channel implementations for the
  same protocol types, allowing an irpc client to talk to the low-level frontend.
  It does not change the wire format or switch the server to irpc.
- `server` is disabled by default: backend interface, HTTPS adapter, frontend and CLI.
  HTTP, CLI, configuration and logging dependencies are optional behind this feature.

## Client

```rust,no_run
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, endpoint::presets};
use iroh_endpoint_address_lookup::IrohAddressLookup;
# async fn example(server_id: EndpointId) -> n0_error::Result<()> {
let server = EndpointAddr::new(server_id).with_ip_addr("127.0.0.1:4433".parse().unwrap());
let endpoint = Endpoint::builder(presets::Minimal)
    .relay_mode(RelayMode::Default)
    .address_lookup(IrohAddressLookup::builder([server]))
    .bind().await?;
// Use this same endpoint for application protocols.
endpoint.close().await;
# Ok(())
# }
```

Call `Endpoint::close()` explicitly. It removes its lookup services and breaks the
reference cycle. A provider stores an ordinary clone of the application's endpoint.
Bootstrap IDs are excluded before any network work. For independent providers on
one endpoint, configure each instance's `.exclude(ids)` with all infrastructure IDs.

Configured addresses are alternative frontends of ONE backend. Connection attempts
race; only the first successful connection is retained and reused. Independent
backends use separate provider instances. A response taking at least two seconds
retires the connection after delivering its result; the next request gives other
frontends a 250 ms head start. This measures RPC time, excluding queueing and the
handshake. A change to the endpoint's home relay URLs is published over the current
connection before retiring it; the next request races all frontends without a
penalty for the previous one. This uses publication updates, with no extra watcher.
Publication is coalesced, retried and
refreshed every five minutes. It publishes relay addresses by default; opt into
`AddrFilter::unfiltered()` for direct addresses. Relay transport must be enabled on
the application endpoint for relay-only bootstrap to work.

## HTTPS-backed frontend

Create a persistent hex secret-key file for each frontend (64 hexadecimal digits),
then configure `frontend.toml`. This is the frontend's persistent iroh identity,
whose public ID clients use to connect. It does not control who may publish or
look up records. Key paths are relative to that configuration file.

```toml
backend_url = "https://dns.iroh.link/pkarr"
# Required deployment ceiling across all frontend identities. Size for your hosts;
# this example is not a measured capacity guarantee.
max_connections = 1000000
max_concurrent_requests = 256

[[endpoints]]
secret_key_file = "frontend.key"
bind_addr = "0.0.0.0:4433"
# Optional: pin this endpoint to a reachable relay.
# relay_urls = ["https://your-relay.example"]
```

```sh
cargo run -p iroh-endpoint-address-lookup --no-default-features --features server --bin iroh-lookup-server -- --config frontend.toml
```

Multiple `[[endpoints]]` entries can use distinct identities and relays on the same
box, sharing one backend. Regional deployments can run this binary against the
same HTTPS backend. Distribute their public IDs, direct addresses and/or relay URLs
out of band. Do not copy one identity across independent frontends.

For the client example, `frontends.toml` contains:

```toml
[[servers]]
id = "<frontend public endpoint ID>"
addrs = [{ Ip = "127.0.0.1:4433" }]
# A relay can also be supplied as { Relay = "https://your-relay.example" }.
```

```sh
cargo run -p iroh-endpoint-address-lookup --example lookup -- frontends.toml publish
cargo run -p iroh-endpoint-address-lookup --example lookup -- frontends.toml resolve TARGET_ID
```

`publish` writes a temporary endpoint's record to the configured backend. Use a
local/test backend unless publishing that record to production is intentional.
The frontend verifies publication signatures; any peer may forward a valid signed record. The HTTPS adapter verifies returned records, bounds response bodies,
rejects redirects, and acknowledges only successful PUTs. Only GET 404 means
missing; other failures return an explicit unavailable response.

Protocol v1 retains the signed pkarr format. Requests/responses are bounded and
encoded like irpc unary RPCs: a Postcard-varint length followed by a Postcard
value, with span propagation disabled. `Request` is the service enum and both
methods return `Response` via a oneshot channel. The production implementation
uses Serde/Postcard without requiring the irpc runtime. The optional `irpc`
feature adds the service implementations; tests check interoperability in both
directions. Each connection carries sequential bidirectional streams, finished after
one frame in each direction. Both
handshakes and requests have deadlines. New larger envelope formats require a new
ALPN.

Connections stay open and are reused, with a 15-second keepalive. Each connection
allows one request stream at a time, paced to at most ten requests per second.
Send and receive windows fit one protocol message; QUIC datagrams are disabled.
The shared limits admit at most 256 simultaneous handshakes and
`max_concurrent_requests` active requests across all frontend identities. Backend
work is never queued: saturation returns unavailable. On an unavailable response,
the client closes the connection and gives alternative frontends a head start on
the next request. Idle connections do not consume request permits. The provider's
publisher retries with backoff.

`max_connections` is required and has no built-in default. Small protocol buffers
do not bound the total memory used by iroh/QUIC per connection; regional capacity
needs load testing with the intended hardware, traffic and relay mix.

## Idle connection memory measurement

Run the opt-in example on Linux or macOS (requires `ps`):

```sh
cargo run --release -p iroh-endpoint-address-lookup --no-default-features --features server --example connection-memory -- --connections 1000 --step 250
```

It runs the real frontend in a child process with a shared empty backend. The
parent opens distinct client endpoints over loopback UDP, completes one lookup
per connection, and holds the connections open using the production transport
limits and keepalive interval. Client memory is excluded from the measurement.

CSV output reports server RSS in KiB at startup, after 32 warmup connections, and
at each checkpoint. Growth per added connection is relative to the warmup sample;
`--connections` includes warmup peers. Each sample is the median of three readings
after a quiet period (`--settle-secs`, default 3). Disconnected peers fail the run.
Use `--warmup` and `--step` to adjust the baseline and checkpoints.

RSS includes allocator retention, resident code, tasks and transport state; it is
not a precise count of live heap allocations. Repeat runs and compare slopes at
larger N. This measures idle direct connections after lookup traffic, not relay
connections, sustained request load, peak handshake memory or HTTPS backend work.
Large N also requires enough client-side memory and file descriptors.

### Large server TLS session caches

The server feature exposes `server::SessionCache`, a bounded cache split across
up to 64 independently locked LRU shards. Lookup and atomic ticket consumption
have expected constant cost. Capacity counts tickets, not connected peers;
a handshake may issue multiple tickets. Storage grows as tickets arrive.
Uneven shard occupancy can evict some tickets before the total capacity is full.

Install it using `Endpoint::builder(...).server_session_storage(Arc::new(
SessionCache::new(capacity)))` on an iroh version exposing that hook. The current
experimental hook is on `rklaehn/server-tls-session-cache`; the standalone
`bench/connection-modes` workspace pins its revision and exercises this path.
Use one cache per endpoint identity. The normal server CLI still builds against
released iroh and does not install this optional custom cache.
