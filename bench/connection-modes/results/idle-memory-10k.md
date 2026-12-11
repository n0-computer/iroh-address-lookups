# 10k-client 0-RTT idle memory

Command (release build, macOS, loopback UDP, noop backend):

```sh
bench/connection-modes/target/release/lookup-connection-modes --mode zero-rtt --clients 10000 --rounds 6 --ticket-grace-ms 200 --idle-observe-secs 120
```

Iroh revision `7b8dd059a9815f3ae75524c5c9ad765432751ab0`, based on PR #4757.
PQ-preferring provider, sharded server session cache with 40,000 slots,
128 publication jobs in flight. All 50,000 reconnects accepted early data;
the initial 10,000 used normal handshakes. No production service was contacted.

Sweeps took 16.04–16.21 seconds: about 622 publications/s during resumed sweeps.
Including the 3-second pause and approximately 0.3-second sampling overhead,
each endpoint publishes about every 19.4 seconds, about 516 publications/s overall.
This deliberately accelerated workload revisits every peer before its 60-second
idle retention expires. At a five-minute interval, 10,000 peers instead average
33.3 publications/s (assuming evenly spread arrivals).

| Stage | Live malloc MiB | RSS MiB |
| --- | ---: | ---: |
| Baseline | 0.51 | 7.52 |
| After last round | 174.44 | 248.36 |
| Quiet for 46 seconds | 123.53 | 244.50 |
| Quiet for 61 seconds | 23.10 | 244.52 |
| Quiet for 123 seconds | 23.10 | 244.52 |
| Server endpoint closed and dropped, cache retained | 19.99 | 244.66 |
| Session cache dropped | 2.41 | 187.67 |
| Allocator pressure relief requested | 2.39 | 185.75 |

Iroh removes connection entries when notified of closure, but retains each idle
RemoteStateActor and its path information for 60 seconds. The source explicitly
calls this an optimization to avoid actor recreation and preserve paths for
subsequent connections (`iroh/src/socket/remote_map/remote_state.rs`,
`ACTOR_MAX_IDLE_TIMEOUT`, `is_idle`, `handle_connection_close`). QUIC also has a
short closing/draining period for in-flight packets.

The approximately 151 MiB live-heap decline around the idle timeout is consistent
with peer-actor cleanup, about 15.5 KiB per peer. This is a timed process-level
measurement, not an allocation-stack profile proving ownership of every byte.
The final publication sweep spans 16 seconds, so peers expire over a range of
quiet-period samples. The test does not issue remote-info queries during idle.

Staged cleanup attributes about 17.6 MiB to the retained TLS session cache and
another 3.1 MiB to the remaining endpoint state. Endpoint address mappings have
no eviction in this revision (`iroh/src/socket/mapped_addrs.rs`, `AddrMap`), but
this test does not individually quantify those maps. Client endpoints remain
alive throughout the server diagnostics, preserving their ticket caches.

RSS is not a measure of live connection state. Even after endpoint and cache
cleanup, RSS stays high while live malloc bytes fall to 2.4 MiB. The macOS
allocator retains address space/pages; explicit pressure relief reclaimed only
a little more RSS in this run. RSS also includes non-malloc mappings, code and
runtime state. Reserved malloc memory was 274 MiB before cleanup and 210 MiB
after pressure relief; reserved memory is not all resident.

The diagnostics use `malloc_zone_statistics(NULL, ...)` for all allocator zones.
RSS is the median of three `ps` readings; heap stats are a subsequent snapshot,
so the values are not exactly simultaneous. No allocator intervention occurs
until after the workload and quiet-period samples. These are one-run local
measurements, not a production capacity estimate.

Raw data: [CSV](lookup-10k-memory.csv), [log](lookup-10k-memory.log).
