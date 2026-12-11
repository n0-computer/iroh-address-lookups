//! Isolated ticket-consumption scaling benchmark; no network traffic.
use clap::Parser;
use iroh_endpoint_address_lookup::server::SessionCache;
use rustls::server::{ServerSessionMemoryCache, StoresServerSessions};
use std::{sync::Arc, time::Instant};

#[derive(Parser)]
struct Args {
    #[arg(long, value_delimiter = ',', default_value = "10000,100000,1000000")]
    entries: Vec<usize>,
    #[arg(long, default_value_t = 1000)]
    operations: usize,
}
fn key(n: usize) -> Vec<u8> {
    let mut key = vec![0; 32];
    key[..8].copy_from_slice(&(n as u64).to_le_bytes());
    key
}
fn main() {
    let args = Args::parse();
    assert!(args.operations > 0);
    println!("store,entries,operations,microseconds_per_take_and_put");
    for entries in args.entries {
        assert!(entries > 0);
        let capacity = entries.checked_mul(2).expect("capacity overflow");
        let mut state = 42u64;
        let keys: Vec<_> = (0..args.operations)
            .map(|_| {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                key((state % entries as u64) as usize)
            })
            .collect();
        for sharded in [false, true] {
            // Headroom avoids shard-skew eviction; compare equal live occupancy.
            let cache: Arc<dyn StoresServerSessions> = if sharded {
                Arc::new(SessionCache::new(capacity))
            } else {
                ServerSessionMemoryCache::new(capacity)
            };
            for n in 0..entries {
                assert!(cache.put(key(n), vec![0; 256]));
            }
            let started = Instant::now();
            for key in &keys {
                let value = cache.take(key).expect("ticket retained");
                assert!(cache.put(key.clone(), value));
            }
            let us = started.elapsed().as_secs_f64() * 1e6 / args.operations as f64;
            println!(
                "{},{entries},{},{us:.3}",
                if sharded { "sharded" } else { "rustls" },
                args.operations
            );
        }
    }
}
