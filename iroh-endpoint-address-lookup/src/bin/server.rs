use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use clap::Parser;
use iroh::{Endpoint, RelayMode, RelayUrl, SecretKey, endpoint::presets};
use iroh_endpoint_address_lookup::server::{HttpsBackend, Server, ServerLimits};
use n0_error::{Result, StdResultExt};
use serde::Deserialize;

#[derive(Parser)]
#[command(about = "Serve iroh address lookup using an existing HTTPS pkarr backend")]
struct Args {
    /// TOML configuration containing backend_url and one or more `[[endpoints]]` entries.
    #[arg(short, long)]
    config: PathBuf,
}
#[derive(Deserialize)]
struct Config {
    backend_url: String,
    max_connections: usize,
    #[serde(default = "default_request_limit")]
    max_concurrent_requests: usize,
    endpoints: Vec<EndpointConfig>,
}
fn default_request_limit() -> usize {
    256
}
#[derive(Deserialize)]
struct EndpointConfig {
    /// File containing a persistent hex-encoded secret key.
    secret_key_file: PathBuf,
    bind_addr: SocketAddr,
    #[serde(default)]
    relay_urls: Vec<RelayUrl>,
}
#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let args = Args::parse();
    let config: Config =
        toml::from_str(&tokio::fs::read_to_string(&args.config).await?).anyerr()?;
    if config.endpoints.is_empty() || config.max_connections == 0 {
        return Err("configure at least one endpoint and a positive connection limit".into());
    }
    let limits = Arc::new(ServerLimits::new(
        config.max_connections,
        config.max_concurrent_requests,
    )?);
    let backend = Arc::new(HttpsBackend::new(config.backend_url.parse().anyerr()?)?);
    let base = args.config.parent().unwrap_or(std::path::Path::new("."));
    let mut servers = Vec::new();
    let result: Result<()> = async {
        for config_endpoint in config.endpoints {
            let secret: SecretKey =
                tokio::fs::read_to_string(base.join(config_endpoint.secret_key_file))
                    .await?
                    .trim()
                    .parse()?;
            let relay_mode = if config_endpoint.relay_urls.is_empty() {
                RelayMode::Disabled
            } else {
                RelayMode::Custom(config_endpoint.relay_urls.into_iter().collect())
            };
            let endpoint = Endpoint::builder(presets::Minimal)
                .secret_key(secret)
                .relay_mode(relay_mode)
                .clear_ip_transports()
                .bind_addr(config_endpoint.bind_addr)?
                .transport_config(Server::transport_config())
                .bind()
                .await?;
            println!(
                "endpoint {} listening on {:?}",
                endpoint.id(),
                endpoint.bound_sockets()
            );
            servers.push(Server::spawn(endpoint, backend.clone(), limits.clone())?);
        }
        tokio::signal::ctrl_c().await.anyerr()?;
        Ok(())
    }
    .await;
    for server in servers {
        server.shutdown().await?;
    }
    result
}
