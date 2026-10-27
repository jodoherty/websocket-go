# model/live — the termination artifact

Whether the read loop, the drain, the close handshake, the keepalive probe
machine, and `decompress`'s segment loop **always finish** — and under which
assumptions.

Proof under assumptions, not trace replay: no finite observation refutes
non-termination, so this artifact has no trace runner and `make live` must not
invoke `go test` (enforced by `cmd/modelgate`'s rules in
`doc/MODEL-HYGIENE.md`). A boundedness property — "the bound is never
exceeded" — is monitorable from a finite prefix and belongs in
`model/cost/`; a liveness property — "it eventually finishes" — belongs here.

`ASSUMPTIONS.json` is the real content and is live today: A1 the peer
eventually closes, A2 the transport eventually resolves, A3 a
`DeadlineStream`'s deadlines fire, A4 a `WithDialer` connection is honest
about its deadlines, A5 net/http bounds request headers ahead of the
upgrader. Every verdict this artifact prints names the assumptions it used:
"proved under {A1, A2}".

No properties yet. `make live` prints `SKIPPED` and the target is outside
`make gate` until the first property lands.
