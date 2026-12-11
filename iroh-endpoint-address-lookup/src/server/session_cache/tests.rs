use super::*;

#[test]
fn disabled_and_replacement() {
    let disabled = SessionCache::new(0);
    assert!(!disabled.can_cache());
    assert!(!disabled.put(vec![1], vec![2]));
    assert_eq!(disabled.get(&[1]), None);
    assert_eq!(disabled.take(&[1]), None);

    let cache = SessionCache::new(1);
    assert!(cache.can_cache());
    assert!(cache.put(vec![1], vec![2]));
    assert!(cache.put(vec![1], vec![3]));
    assert_eq!(cache.get(&[1]), Some(vec![3]));
    assert_eq!(cache.take(&[1]), Some(vec![3]));
    assert_eq!(cache.take(&[1]), None);
    assert!(cache.put(vec![2], vec![4]));
    assert!(cache.put(vec![3], vec![5]));
    assert_eq!(cache.take(&[2]), None);
    assert_eq!(cache.take(&[3]), Some(vec![5]));
}

#[test]
fn bounded_and_lru_within_shards() {
    let cache = SessionCache::new(128);
    let keys: Vec<_> = (0u64..)
        .map(|n| n.to_le_bytes().to_vec())
        .filter(|key| std::ptr::eq(cache.shard(key).unwrap(), &cache.shards[0]))
        .take(3)
        .collect();
    for key in &keys[..2] {
        assert!(cache.put(key.clone(), vec![1]));
    }
    assert!(cache.get(&keys[0]).is_some());
    assert!(cache.put(keys[2].clone(), vec![1]));
    assert!(cache.get(&keys[0]).is_some());
    assert!(cache.get(&keys[1]).is_none());
    assert!(cache.get(&keys[2]).is_some());

    for capacity in [1, 63, 64, 65, 1000] {
        let cache = SessionCache::new(capacity);
        for n in 0u64..10000 {
            cache.put(n.to_le_bytes().to_vec(), vec![0]);
        }
        let entries: usize = cache.shards.iter().map(|s| s.lock().unwrap().len()).sum();
        let limit: usize = cache
            .shards
            .iter()
            .map(|s| s.lock().unwrap().cap().get())
            .sum();
        assert_eq!(limit, capacity);
        assert!(entries <= capacity);
    }
}

#[test]
fn concurrent_take_has_exactly_one_winner() {
    use std::sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering},
    };
    let cache = SessionCache::new(1000);
    cache.put(vec![1; 32], vec![2; 256]);
    let barrier = Barrier::new(16);
    let winners = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..16 {
            scope.spawn(|| {
                barrier.wait();
                if let Some(value) = cache.take(&[1; 32]) {
                    assert_eq!(value, vec![2; 256]);
                    winners.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(winners.load(Ordering::SeqCst), 1);
}

#[test]
fn poisoned_shard_fails_closed() {
    let cache = SessionCache::new(1);
    cache.put(vec![1], vec![2]);
    let _ = std::panic::catch_unwind(|| {
        let _guard = cache.shards[0].lock().unwrap();
        panic!("poison the shard");
    });
    assert_eq!(cache.get(&[1]), None);
    assert_eq!(cache.take(&[1]), None);
    assert!(!cache.put(vec![3], vec![4]));
}
