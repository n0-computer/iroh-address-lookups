# iroh-endpoint-address-lookup

Publish and resolve signed endpoint records over one persistent iroh connection.
The provider uses the application's main endpoint. The standalone frontend forwards
GET/PUT requests to an existing HTTPS pkarr server: no iroh-dns-server changes are
needed. A future Valisk backend can implement the same `Backend` trait.

## Features

- Protocol types and codec are always available, including with `--no-default-features`.
- `client` is enabled by default: `IrohAddressLookup` and the reusable `Client`.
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
backends use separate provider instances. Publication is coalesced, retried and
refreshed every five minutes. It publishes relay addresses by default; opt into
`AddrFilter::unfiltered()` for direct addresses. Relay transport must be enabled on
the application endpoint for relay-only bootstrap to work.

## HTTPS-backed frontend

Create a persistent hex secret-key file for each frontend (64 hexadecimal digits),
then configure `frontend.toml`. Key paths are relative to that configuration file.

```toml
backend_url = "https://dns.iroh.link/pkarr"
max_connections = 128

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
The frontend verifies publication signatures and requires the authenticated peer
ID to match. The HTTPS adapter verifies returned records, bounds response bodies,
rejects redirects, and acknowledges only successful PUTs. Only GET 404 means
missing; other failures return an explicit unavailable response.

Protocol v1 retains the signed pkarr format. Requests/responses are bounded and
FIN-delimited; each connection carries sequential bidirectional streams. Both
handshakes and requests have deadlines. New larger envelope formats require a new
ALPN. Valisk is an adapter boundary here, not an implemented backend.
