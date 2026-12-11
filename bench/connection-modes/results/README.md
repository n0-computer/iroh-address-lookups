# 10,000-client measurements — 2026-12-10

Local loopback UDP, noop backend, release build, classical TLS, two Tokio workers per process. Each distinct client endpoint publishes once per round, with 128 concurrent operations. Server cache capacity: 40,000 sessions. Three-second pause before median-of-three server RSS sampling. Client memory excluded. CSV CPU is server CPU between samples, including settling time.

| Mode | Outcome | Last measured server RSS | RSS growth / client | Subsequent round server CPU |
| --- | --- | ---: | ---: | ---: |
| Persistent | All six rounds completed; all 10,000 connections live | 1,187.5 MiB | 120.8 KiB | 1.29–1.47 seconds |
| Short-lived, 50 ms grace | All six rounds completed, with fallbacks | 316.7 MiB | 31.6 KiB | 11.59–14.13 seconds |
| Short-lived, 200 ms grace | Initial round + three reconnect rounds completed; fourth reconnect round timed out | 231.9 MiB | 23.0 KiB | 13.69–15.04 seconds |
| Short-lived, 500 ms grace | Initial round completed; first reconnect round timed out | 206.1 MiB after initial round | — | — |

The 50 ms run accepted early data on 41,899 / 50,000 reconnects (83.8%); 7,970 had no usable ticket and 131 rejected early data. The first two reconnect rounds each accepted all 10,000 attempts, so testing only those would have missed the renewal problem.

The 200 ms run accepted all 30,000 attempts in the three completed reconnect rounds. Its next round timed out after more than 9,000 publications completed; incomplete-round latency, memory and acceptance counts are not reported. The 500 ms run also timed out. Longer grace alone is therefore not a demonstrated solution; the timeout cause remains unresolved.

RSS includes session cache, remote endpoint state and retained allocator pages, and is not live heap or sampled peak memory. Short-lived mode has 10,000 clients, not 10,000 simultaneous connections. These accelerated runs do not establish behavior at real publication intervals, on relays or with PQ. CPU/latency are affected by different pacing; this is not a matched-throughput benchmark. About fivefold lower RSS in the completed 200 ms rounds is promising, but that mode did not finish reliably.

Raw CSVs and stderr logs are adjacent. The benchmark manifest pins the iroh server-cache patch revision. Production client connection policy remains persistent.

Follow-up: [completed P-384 and X25519 repeats and CPU profiling](x25519.md).

[Custom session-cache implementation and scaling measurements](session-cache.md).

[10,000-client PQ versus X25519 comparison](pq-vs-x25519-10k.md).
