//! Publish or resolve over iroh using a TOML list of bootstrap EndpointAddrs.
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use iroh::{Endpoint, EndpointAddr, EndpointId, endpoint::presets, endpoint_info::EndpointInfo};
use iroh_endpoint_address_lookup as lookup;
use n0_error::{Result, StdResultExt};
use serde::Deserialize;

#[derive(Parser)]
struct Args {
    /// TOML file containing frontends of a single backend in `servers`.
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Look up a published endpoint.
    Resolve { endpoint_id: EndpointId },
    /// Publish this temporary endpoint's direct addresses and keep it online.
    Publish,
}

#[derive(Deserialize)]
struct Config {
    servers: Vec<EndpointAddr>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let config: Config = toml::from_str(&tokio::fs::read_to_string(args.config).await?).anyerr()?;
    let endpoint = Endpoint::builder(presets::Minimal)
        .relay_mode(iroh::RelayMode::Default)
        .bind()
        .await?;
    let client = lookup::Client::new(&endpoint, config.servers)?;
    let result: Result<()> = async {
        match args.command {
            Command::Resolve { endpoint_id } => match client.lookup(endpoint_id).await? {
                Some(packet) => println!("{:#?}", EndpointInfo::from_pkarr_signed_packet(&packet)?),
                None => println!("No published record"),
            },
            Command::Publish => loop {
                let packet = EndpointInfo::from(endpoint.addr())
                    .to_pkarr_signed_packet(endpoint.secret_key(), 30)?;
                client.publish(&packet).await?;
                println!("Published {}", endpoint.id());
                tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {},
                    signal = tokio::signal::ctrl_c() => { signal.anyerr()?; break; },
                }
            },
        }
        Ok(())
    }
    .await;
    drop(client);
    endpoint.close().await;
    result
}
