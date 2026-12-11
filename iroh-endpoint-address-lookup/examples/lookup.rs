//! Publish or resolve over iroh using a TOML list of bootstrap EndpointAddrs.
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use iroh::{
    Endpoint, EndpointAddr, EndpointId,
    address_lookup::{AddrFilter, AddressLookup, AddressLookupBuilder},
    endpoint::presets,
};
use iroh_endpoint_address_lookup as lookup;
use n0_error::{Result, StdResultExt};
use n0_future::StreamExt;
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
    let result: Result<()> = async {
        let provider = lookup::IrohAddressLookup::builder(config.servers)
            .addr_filter(AddrFilter::unfiltered())
            .into_address_lookup(&endpoint)?;
        match args.command {
            Command::Resolve { endpoint_id } => {
                let item = match provider.resolve(endpoint_id) {
                    Some(mut results) => results.next().await.transpose()?,
                    None => None,
                };
                match item {
                    Some(item) => println!("{:#?}", item.endpoint_info()),
                    None => println!("No published record"),
                }
            }
            Command::Publish => {
                endpoint.address_lookup()?.add(provider);
                println!("Publishing {}; press Ctrl-C to stop", endpoint.id());
                tokio::signal::ctrl_c().await.anyerr()?;
            }
        }
        Ok(())
    }
    .await;
    endpoint.close().await;
    result
}
