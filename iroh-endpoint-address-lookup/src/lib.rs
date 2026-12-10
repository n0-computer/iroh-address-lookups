//! Address publication and lookup over iroh.
//!
//! The wire protocol is always available. `client` (default) provides a lookup
//! service using the application's endpoint. `server` adds an HTTPS-backed
//! frontend and binary. Neither iroh nor iroh-dns-server needs modification.
#![deny(missing_docs, rustdoc::broken_intra_doc_links)]
#[cfg(feature = "client")]
mod client;
pub mod protocol;
#[cfg(feature = "client")]
pub use client::{Client, IrohAddressLookup, IrohAddressLookupBuilder, lookup, publish};
#[cfg(feature = "server")]
pub mod server;
