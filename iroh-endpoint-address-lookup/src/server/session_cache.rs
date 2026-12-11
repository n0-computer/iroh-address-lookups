//! Bounded TLS session storage for frontends serving many clients.
use std::{
    collections::hash_map::RandomState, fmt, hash::BuildHasher, num::NonZeroUsize, sync::Mutex,
};

use lru::LruCache;
use rustls::server::StoresServerSessions;

type Shard = Mutex<LruCache<Vec<u8>, Vec<u8>, RandomState>>;
const MAX_SHARDS: usize = 64;

/// A bounded, sharded TLS session cache with expected O(1) lookup and removal.
///
/// Capacity counts tickets, not connections or endpoint IDs. A handshake can
/// issue multiple tickets. Capacity is divided across at most 64 independently
/// locked shards, so uneven occupancy can evict tickets before the total limit
/// is reached. Each shard evicts its least recently used ticket when full.
/// Storage grows on demand, rather than allocating the entire capacity up front.
///
/// [`StoresServerSessions::take`] atomically removes a ticket: only one caller
/// can consume a given insertion, as required for stateful 0-RTT replay protection.
/// Use a separate cache for each server endpoint identity. Rustls validates ticket
/// lifetimes; this cache bounds retained entries but does not run an expiry task.
///
/// Install it with iroh's `Builder::server_session_storage` on a version exposing
/// that hook. It does not configure the client's ticket cache.
pub struct SessionCache {
    shards: Vec<Shard>,
    hash: RandomState,
    capacity: usize,
}

impl SessionCache {
    /// Creates a cache with at most `capacity` entries. Zero disables storage.
    pub fn new(capacity: usize) -> Self {
        let count = capacity.min(MAX_SHARDS);
        let shards = (0..count)
            .map(|index| {
                let size = capacity / count + usize::from(index < capacity % count);
                let mut cache = LruCache::unbounded_with_hasher(RandomState::new());
                // resize sets the bound without reserving space for every ticket.
                cache.resize(NonZeroUsize::new(size).expect("nonempty shard"));
                Mutex::new(cache)
            })
            .collect();
        Self {
            shards,
            hash: RandomState::new(),
            capacity,
        }
    }

    fn shard(&self, key: &[u8]) -> Option<&Shard> {
        if self.shards.is_empty() {
            return None;
        }
        let index = (self.hash.hash_one(key) % self.shards.len() as u64) as usize;
        self.shards.get(index)
    }
}

impl fmt::Debug for SessionCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never expose session keys or secrets through Debug.
        f.debug_struct("SessionCache")
            .field("capacity", &self.capacity)
            .field("shards", &self.shards.len())
            .finish_non_exhaustive()
    }
}

impl StoresServerSessions for SessionCache {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        let Some(shard) = self.shard(&key) else {
            return false;
        };
        let Ok(mut cache) = shard.lock() else {
            return false;
        };
        cache.put(key, value);
        true
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.shard(key)?.lock().ok()?.get(key).cloned()
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.shard(key)?.lock().ok()?.pop(key)
    }

    fn can_cache(&self) -> bool {
        self.capacity != 0
    }
}

#[cfg(test)]
mod tests;
