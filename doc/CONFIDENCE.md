# Confidence

The layers of test evidence for the `ws` package, weakest to strongest.
(Moved from `README.md`, which is reserved for the project owner's
hand-written editing.)

1. **Unit tests** (`go test ./ws`) — internal consistency: round-trips,
   close-code semantics, keepalive, origin policy, upgrade validation.
2. **RFC test vectors** (`ws/vectors_test.go`) — pins the implementation to
   the spec rather than to itself: the §1.3 handshake example and the §5.7
   frame examples (masked/unmasked, fragmented, 256-byte and 64KiB length
   forms) are taken verbatim from the RFC. If both sides of our stack were
   wrong in the same way, these still fail.
3. **Fuzzing** (`make fuzz`; deeper: `go test -fuzz=<target> -fuzztime 600s ./ws`) —
   seven targets, each run 10 s in the gate. The frame decoder is hammered
   with arbitrary byte streams; the invariant is "no panic, no infinite
   loop, frame or error". Beyond the codec, six connection-level targets
   pump arbitrary streams through the protocol state machines: the session
   read loop across all four state variants (masking side × compression —
   where sequence bugs live: fragmentation interleaved with close, RSV1
   across frames, size and UTF-8 limits on reassembled messages, and
   close-code resolution), raw traffic with interleaved legal writes, the
   RFC 7692 extension-negotiation parsers, the subprotocol selection/echo
   logic, the client's 101-response parser, and Dial's URL→target
   resolution (which also asserts the request it builds carries no
   CRLF-injection surface). Tens of millions of executions pass clean; the
   seed corpus is the legal-frame catalogue every connection-level target
   starts from.
4. **Cross-implementation interop** (`e2e/e2e_test.go`) — the strongest
   conformance evidence: Node's `ws` library (a completely separate
   codebase) plays both roles. Node client ↔ Go server verifies echo,
   binary, subprotocols, header-based bearer auth (something browsers can't
   do), 401 rejection, the 1001 close, **and permessage-deflate in both
   directions** (the negotiated extension is asserted, and a 512 KiB binary
   round-trips compressed). Go client ↔ Node server verifies the same in
   reverse, including a custom 4001 close code and compressed traffic
   (`Session.Compressed()` asserted). See `doc/COMPRESSION.md` for the details
   the interop forced (header spelling, the decompression tail, the
   compressor's Flush-then-truncate shape).
5. **Browser e2e** (`npm test`) — the user-visible surface in two real
   engines: handshakes, origins, tokens, close codes as the browser
   reports them.
6. **Race detector** (`go test -race ./...`) — the concurrency guarantees
   (write/close from any goroutine, single reader) hold under the
   scheduler's stress.
7. **Concurrency stress tests** (`ws/concurrency_test.go`) — the `Session`
   (and `RawConn`) state machine is hammered from many goroutines against the
   documented contract: N simultaneous `Close` calls must all observe the same
   winner's recorded error; `ReadMessage` racing a local `Close` must
   terminate consistently; many writers racing a `Close` must each get
   either success or the recorded error, never a torn state; and writes
   after close must always fail. Each body runs ~200 iterations under
   `-race`.
8. **Allocation budget** (`ws/memory_test.go`) — pins the per-frame
   allocation cost with `testing.AllocsPerRun` so a regression (an escaped
   buffer, a fresh copy, a stray slice) fails the gate instead of quietly raising
   GC pressure on every message. The budget: a `writeFrame` does **zero**
   allocations in steady state (all per-frame buffers are per-connection
   scratch: the header, the random mask key, and the masked copy are
   reused), and a `readFrame` does exactly **one** — the payload, which the
   caller owns and so cannot be pooled.
9. **Benchmarks** (`make bench`) — pin the per-message and
   per-connection cost so a regression is visible: codec write/read on
   both sides of the masking rule, an end-to-end `WriteMessage`→`ReadMessage`
   round trip over an in-memory pipe, the handshake on both sides
   (server header validation + 101 write, client request + response
   verification), the fast close path, and the handshake accept key. The
   per-connection entries matter because a handshake or close flood
   multiplies that cost: a slow open/close is resource amplification. The
   *bounded* slow paths are deliberately not benchmarked — Close against a
   stalled transport sits out its write bound (the connection's
   `WithWriteTimeout` when set, the fixed `closeWriteTimeout` fallback
   otherwise) per b.N ramp phase; those bounds are correctness properties
   pinned by deadline tests (`TestWriteDeadlineUnsticksClose`,
   `TestKeepaliveProbeWriteBounded`).
   On a Ryzen 7600X a 1 KiB round trip is ~1.4 µs (~710 MB/s) with a single
   allocation (the payload), the masked client write is ~190 ns with zero
   allocations, each side of the handshake is ~3 µs, and the accept key is
   ~130 ns.
10. **Statement coverage** — the library sits at **95.5–95.8% statement
    coverage** (the half-point spread is run-to-run variance: the
    dial-cancellation race test hits `cancelHook.fire`'s already-decided
    branch only when the race lands that way), the same figure whether the
    unit suite alone or the unit and e2e suites are combined. The e2e
    suite (`go test ./e2e -cover
    -coverpkg=./ws`) exercises the real-network `Dial` and the mTLS
    handshake; its count-mode profile merges with the unit profile
    (per-block max of the hit counts), and the combined figure confirms
    no statement is reachable only from e2e — the unit suite already
    covers the TLS client and mTLS paths via `httptest`. `make coverage`
    prints the unit-only figure.
11. **Branch coverage** — `go test -cover` counts statements, not the
    outcomes of a condition, so branch coverage is measured separately with
    `cmd/branchcov`: it walks the package AST and, for every `if`/`for`/
    `switch`/`select`, derives each outcome from the basic-block counts in a
    count-mode profile (an `if`'s false branch is "the header was evaluated
    more times than its body was entered"; a `for`'s entry and exit are the
    header and body block counts; a `switch` gets one outcome per case plus a
    no-match). The library sits at **91.9% branch coverage** (581 of 632
    outcomes; the count varies by one or two between runs, because a few
    outcomes depend on scheduling in the stress tests). The uncovered
    outcomes are error paths that are structurally
    unreachable without fault injection: the `crypto/rand.Read` error paths
    (it does not fail), the flate writer/reader error paths (the encoder and
    decoder do not fail on well-formed input), a guard against an unexpected
    compressor stream tail, a closed-state check the write mutex makes dead,
    and mid-handshake write/hijack failures that need a live connection to
    fail at exactly the wrong instant, plus a few defensive guards their
    callers make moot (an empty subprotocol group or token, a nil response
    body). `make branchcov` reproduces the number;
    `cmd/branchcov` also documents two limits shared with every
    standard-profile tool (operand-level short-circuiting inside a boolean
    expression, and break-versus-condition-false loop exits).
12. **MC/DC** — the strictest decision-criterion level in common use
    (DO-178C, ISO 26262): for every decision with two or more conditions,
    each condition must be shown to *independently* affect the outcome —
    a pair of executions in which only that condition changes, every other
    condition holds, and the decision flips. Go cannot observe this at
    runtime (profiles carry no condition values, and recording them would
    require instrumenting the source, which breaks short-circuit semantics
    — `isReadTimeout`'s second operand reads the variable the first sets),
    so the criterion is held the way DO-178C practice does for languages
    without native support: `cmd/mcdc` statically enumerates every compound
    decision in `ws.go` (each `&&`/`||` expression, nested ones included) and
    computes the required independence pairs from the boolean structure;
    `ws/mcdc_test.go` provides one subtest per pair, each asserting the
    observable outcome that only that decision flip produces. The tool
    re-checks every trace against the live source — a new or changed
    compound condition, a renamed test, or a pair that no longer flips the
    decision fails the gate. Current state: **43 compound decisions, 97
    required pairs, all traced** (the permessage-deflate RSV gates and the
    extension-negotiation parsing contribute 14 of the decisions);
    the other 262 if/for conditions are single-condition (branch-level, no
    MC/DC requirement). `make mcdc` reproduces the audit.
13. **Mutation gate** (`make mut`) — the reverse check on the test
    evidence above: `cmd/mut` applies each of **81 curated security-
    relevant mutants** to a scratch copy of the ws package and requires the
    full test suite to kill it. Each mutant is a single one-spot rewrite of
    `ws/ws.go` — an operator flip (`>` → `>=`, `==` → `!=`), a bound
    change (125 → 126, 4999 → 4998), a deleted guard (the masking rule, the
    RSV1 gate, the pipelined-bytes abort, the subprotocol echo check), or a
    constant shift (the accept GUID, the close-code range) — curated to the
    library's security invariants, one or two per invariant: the frame
    codec and masking, fragmentation and the size/decompression bounds, the
    close-code table and close state machine, the handshake in both
    directions, the subprotocol negotiation, the origin gate, and the
    compression negotiation. The classification: a failing test is
    **KILLED** (the suite catches that bug); a passing suite is **SURVIVED**
    — the suite would *not* have caught that bug, which is a real test gap,
    and any surviving non-equivalent mutant fails the gate; a mutant that
    does not compile is discarded from the verdict as **UNCOMPILABLE**
    (standard mutation-testing practice) and flags a stale registry entry.
    Patterns are validated to occur exactly once in the live source, the
    same discipline as `cmd/mcdc`. The gate also verifies its own
    environment: before the first mutant runs it probes that the local
    toolchain (which every scratch run is pinned to) can load the module,
    and a run in which every single mutant is uncompilable fails it — a
    gate that would verify nothing must never pass. Current state:
    **81 mutants, 81 killed,
    0 survivors** — every invariant in the registry is pinned by at least
    one test, and the gate keeps it that way: a test that gets deleted or
    weakened stops killing its mutant.
14. **Containment ledger** (`make cost`) — what a peer can make the library
    *spend*, pinned by counted work rather than by outcomes.
    `model/cost/LEDGER.json` accepts an envelope only together with the
    `go test` functions that measure it; the target runs exactly that list, and
    `cmd/modelgate` fails the run if a listed test has been renamed or deleted
    (otherwise `go test -run` matches nothing and calls that success). Current
    state: **3 envelopes**. `ENV:inflate-probe-work`: the permessage-deflate
    final-block boundary probe inflates at most the message-size bound per probe,
    measured identical (98,304 bytes at a 64 KiB limit) for wires standing for
    1 MiB, 16 MiB and 64 MiB of payload, and killed by a mutant that removes the
    cap. `ENV:declared-length-alloc`: a frame's payload buffer is exactly the
    length the peer declared — measured as the largest buffer the codec is ever
    asked to fill with zero payload bytes delivered (1 MiB declared, 1 MiB
    handed) — and an over-limit declaration hands the reader nothing at all, so
    the cap is applied before the allocation. `ENV:retained-inflate-scratch`:
    decompression scratch tracks recent use rather than the connection's peak
    (1,049,619 B retained after a 1 MiB message, 1,043 B once small traffic
    follows), with both directions of the guard under mutation. The authority
    here is the declared contract plus the deterministic measurement, never an
    RFC citation: that separation of artifacts is `doc/MODEL-HYGIENE.md`.

A note on `synctest`: we use it exactly where it fits, and nowhere else.
The keepalive read loop is timing logic — probe at the boundary, kill on
the repeat, reset on activity — so `ws/keepalive_synctest_test.go` drives
it in a bubble with a fake `net.Conn` whose Read blocks on a bubble
channel or a bubble timer: the clock advances *exactly* to each deadline,
and the tests assert a ping fired at the precise boundary instant (0.00 s
of real time, immune to machine load). That works because every blocking
point in the bubble is a channel or timer. The two things `synctest`
cannot model are exactly the two things our other tests avoid it for:
blocking on I/O (real sockets and `net.Pipe` are not durably blocked, so
the clock never advances) and handing a mutex between goroutines (a mutex
waiter is not durably blocked either — which is why the write-wedge
regression test in `longrunning_test.go` uses a channel-gated fake conn
with a short real timer instead). Using `synctest` on the keepalive also
caught a real design bug: the original implementation's ping was
unreachable in the read loop, and `WithIdleTimeout` silently killed idle
connections instead of keeping them alive.

Security-relevant invariants baked into the design: clients must mask
(enforced both directions — RFC §10.3), message size limits (DoS bound —
and, with permessage-deflate, the bound is enforced on the *decompressed*
size during inflate, so a high-ratio payload cannot inflate past it — an
oversized frame header is closed with 1002 per §7.1.7, and a message that
overruns the limit while fragmenting or inflating terminates the
connection at the bound), strict same-origin default, constant-time token
comparison in the demo, TLS-only client-cert trust (verification is the
TLS layer's, the library only checks presence), and the default `wss://`
client verifying the server's hostname against the system root store (the
TLS `ServerName` is the dial host's hostname, so a hostname that does not
match the certificate — or any untrusted chain — fails the dial; a
`WithDialer` connection carries whatever trust policy the dialer sets), strict subprotocol token
validation (RFC 6455 §1.9: 1#token over U+0021..U+007E minus the RFC 2616
separators — a token containing a comma or similar could not corrupt or
split the Sec-WebSocket-Protocol header, enforced on client offers and on
the server's advertised tokens alike, so a misconfigured token fails the
handshake with 400 instead of being echoed in the 101), client-side verification
of the server's subprotocol selection (RFC §1.9 — an echoed token must be
one the client offered, and only one; `checkSubprotocolEcho`), the
permessage-deflate RSV state machine (RSV1 is legal only on the first
frame of a negotiated compressed data message; RSV1 on a control or
continuation frame, or RSV1 without the extension, is a 1002 protocol
error; RSV2/RSV3 are always errors), the §7.1.7 close discipline (every
frame-level protocol violation — masking, reserved-bit misuse, a malformed
or oversized frame, an unknown opcode — is answered with a 1002 close
frame before the transport is torn down, so the peer sees the close rather
than a bare TCP close), the §7.1.5 resolution of every abrupt end (the peer's
bytes stopping at a read boundary *or* part-way through a header, a length
field, or a payload both mean no Close frame was received, so both read as
status 1006 and never as a bare I/O error), the closing state's split write
policy (§5.5.1 forbids only *data* frames after a Close is sent, while §5.5.2
still owes a Pong — its sole excuse is a Close *received* — and still permits a
Ping, so a ping arriving mid-handshake is answered and the peer's close code
survives for the closing read to learn, while a pong the transport itself
refuses is a broken pipe and ends the read),
a failed decompression answered with a Close frame — 1002 for a corrupt or
truncated stream, 1009 for a payload that overflows the message limit once
expanded — rather than the silent teardown that used to leave the peer resolving
a bad compressed payload to 1006, and UTF-8 validation on text frames
(RFC 6455 §5.6 — a non-UTF-8 text message, whole, reassembled from
fragments, or compressed, fails the connection with 1007, the close Node's
ws and browsers use; an OpText write that is not valid UTF-8 is refused
before it reaches the wire) and on close-frame reasons received from the
peer (RFC 6455 §7.1.5/§8.1 — a close frame whose reason is not valid
UTF-8 is a protocol violation, failed with 1002 and never delivered to the
application, so a peer cannot plant arbitrary bytes — newlines included —
in CloseError.Reason; an outgoing reason that is not valid UTF-8 is
dropped, the frame carrying the code alone), client-side verification of the
server's permessage-deflate response (the extension must be one the client
offered, at most once, and must not demand more of the client's compressor
than it allows), and option limits that fall back to the defaults rather
than degrading (`sanitizeLimits`): non-positive message sizes and negative
timeouts can never silently disable a protection. The per-connection
write timeout is the bound on the read path's own writes — the automatic
pong and the keepalive probe — so a peer that sends pings but never reads
pins the pumping goroutine only until that bound fires and the connection
dies (the bound is the defense against the ping stall, which is also the
per-connection cost it lets an attacker buy), and `Close`'s close-frame
write obeys the same bound (with a fixed fallback when the caller set
none), so teardown of a stalled connection is always finite. A
transport-level write failure fails the connection with the error
recorded — the same verdict the read path gives a failed pong or
keepalive probe — so an unchecked writer cannot keep re-stalling a broken
transport: the first failed write costs the bound once, and every later
write or `Close` fast-fails with the recorded error, `Closed()` turns true
for background writers, and the transport is closed so a blocked reader
wakes and a hijacked conn cannot leak (pinned by
`TestWriteTransportFailureFailsConnection` and
`TestWriteFailureAfterConcurrentClose`, the latter also pinning that a
concurrent `Close` that wins the race keeps its own recorded error).
The deadline options are either enforced or absent, never silently inert
(v0.7.0): a session is only created with a nonzero `WithIdleTimeout` or
`WithWriteTimeout` over a channel that claims to enforce deadlines — a
hijacked `net.Conn`, or a stream implementing `ws.DeadlineStream` (a bare
stream is adapted only when it implements `DeadlineStream`, and its
deadline calls pass through untouched). Every other path is refused at
handshake: the extended-CONNECT branch of `Upgrader.Upgrade` with a 501
before the tunnel opens, and `Upgrader.SessionOnStream` with
`ErrNoDeadlineSupport`. The trust boundary is the claim itself: the
library does not verify that a `DeadlineStream`'s deadlines actually fire,
and a `WithDialer` connection is trusted by construction — a transport
whose deadline methods are no-ops is the application's responsibility
(pinned by `TestSessionOnStreamRefusesDeadlineOptions`,
`TestExtendedConnectRejectsDeadlineOptions`,
`TestExtendedConnectDeadlineWaiver`, and the
`TestMCDCStreamDeadlines` matrix).

The client's handshake-response read is likewise bounded against a
header-flood memory DoS. The bare `http.ReadResponse` the handshake is
parsed with accumulates headers with no size limit — unlike the stdlib
`http.Client`, which caps response headers at 1 MiB — so a malicious or
compromised server (reaching a `ws://` client over an untrusted network, or
the destination of a deliberate `wss://` dial) could exhaust client memory by
streaming an unbounded number of handshake headers. The handshake therefore
pre-reads the status line and headers through a line-bounded, size-capped
reader before parsing: any single header line longer than the read buffer is
rejected (`bufio` reports the overflow without pulling more), and the
accumulated header set is capped at 1 MiB (`handshakeHeaderLimit`); the
capped in-memory copy is what the parser sees, and the frame codec continues
from the original reader, which the head read leaves positioned at the first
frame. The server side needs no equivalent: `net/http` caps *request* headers
at `MaxHeaderBytes` (1 MiB) before any handler — including the upgrader —
runs. (pinned by `TestReadHandshakeResponseHead` and
`TestDialRejectsHeaderFlood`.)

**Termination is assumption-based, not proof-based.** Every "reads always
terminate" claim in this document rests on the named assumptions in
`model/live/ASSUMPTIONS.json` — A1 (the peer eventually sends a Close frame
or ends the transport), A2 (the transport eventually delivers, fails, or
goes silent past the configured window), A3 (a `DeadlineStream`'s deadlines
actually fire), A4 (a `WithDialer` connection is honest about its deadlines),
and A5 (net/http bounds request headers). `model/live/` is a scaffold —
`make live` prints `SKIPPED` — so today there is no termination verdict citing
those names; the 1006-resolution and close-frame machinery guarantees that a
connection that ends does so consistently, not that one must end.
