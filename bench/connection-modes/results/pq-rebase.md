# Rebase onto PQ-default PR #4757

The session-store branch now ends at `7b8dd059a9815f3ae75524c5c9ad765432751ab0`,
based on PR #4757 head `dae2c11f185fc7be5a35643c69ddc8de8b711151`.
Both session-store commits are patch-equivalent to the prior branch according
to `git range-diff`. The old tip is preserved locally as
`rklaehn/server-tls-session-cache-before-pq`.

The standalone benchmark enables `tls-ring-ml-kem`. Its default prefers
X25519MLKEM768 with classical fallback; `--x25519` restricts both endpoints
to classical X25519. The benchmark lockfile resolves ml-kem 0.3.7; the iroh
workspace tests use its checked-in lockfile, with ml-kem 0.3.4.

Validation: all six 0-RTT/session-cache tests and all three applicable key-exchange
tests passed. The latter verify hybrid negotiation by default and explicit
X25519 for ordinary and resumed connections.

Both local noop smoke tests completed six rounds with 64 clients, 200 ms ticket
grace, one-second settling and 4,096 session slots. Each accepted all 320
reconnect attempts as 0-RTT, without fallback. These are compatibility tests,
not large-scale CPU measurements.

Initial tests using the default 256 slots also completed all publications, but
some early data was rejected: that configuration gives each shard just four
slots, allowing shard-local eviction. Both modes exercised fallback successfully.
The larger-cache repeats isolate handshake compatibility from that capacity effect.

No new PR was opened. Historical performance reports describe their original
revisions and providers; their measurements have not been relabeled as PQ.
