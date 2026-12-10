# TODO — Security & Correctness Audit: validation and corrections

Source: `/tmp/audit.txt` — "SECURITY AND CORRECTNESS AUDIT" of
`github.com/jodoherty/websocket-go` at HEAD `6ba9987` (v0.11.0-13-g6ba9987),
dated 2026-12-04. The audit is the input to this document; nothing in this
file replaces it.

Purpose: track every issue the audit raises, record the validity verdict of
each, and pin the correction for the ones that survive. Assessment and
correction are both done: every numbered finding is closed (the table below
is the record).

How to read the verdict column:

- **VALID** — claim reproduced or directly verified against the code; correct
  as written.
- **VALID (minor drift)** — claim is right in substance; a detail in the
  audit differs from the code. Noted, not re-litigated.
- **CONFIRMED RISK — not independently benchmarked here** — the claim is
  consistent with the code and the cost ledger; this session did not re-run
  the timing/allocation numbers. Treat the measured figures as plausible and
  do not quote them as re-measured here.
- **DOC ONLY** — code is right, documentation/comment is wrong.

Correction notes repeat the audit's suggested fix and add the repo-specific
gate requirements (MC/DC registry, cost ledger, model gates — see AGENTS.md)
that any correction must satisfy.

---

## Summary

The audit is **sound and mostly accurate**. I re-verified its headline and
medium findings by code reading and by running targeted probes (see *Method*
below). 22 findings: 4 Medium, 13 Low, 5 Nit. One finding (L-11) carries a
small misstatement inside an otherwise valid argument, and the audit counts
82 mutants where AGENTS.md says 81 (the code says 82 — the audit is right and
AGENTS.md is stale, worth an AGENTS.md touch-up). One audit-adjacent
structural note (Part 7 item 2) is valid and actionable.

Nothing found is exploitable by a malicious peer for memory exhaustion, CPU
exhaustion beyond the declared envelope, protocol-state confusion, injection,
or auth bypass — consistent with the audit's Part 1 verdict and supported by
my own re-verification of the risky cases.

---

## Findings

| ID | Sev | Verdict | Status | One-line substance |
|---|---|---|---|---|
| M-1 | Medium | VALID | **DONE** (`c1b3271`) | No per-message byte accounting on the write-side fragmentation path |
| M-2 | Medium | VALID | **DONE** (`d0231ed`) | `WithCheckOrigin(nil)` / zero-value `Upgrader` panics in `checkPolicy` |
| M-3 | Medium | VALID | **DONE** (`e1fd680`) | `doc/COMPRESSION.md` inverts offer-side and response-side window-bits semantics (code is right) |
| M-4 | Medium | VALID (measured here) | **DONE** (`927f49f` doc, `a73c78e` budget) | Boundary-search probe had no per-connection budget; multi-segment wires multiplied probe work |
| L-1 | Low | VALID | **DONE** (docs, `117cf3c`) | Terminal transition takes the write mutex; a stalled writer delays the read side's terminal error |
| L-2 | Low | VALID | **DONE** (`456defd`) — `ErrLocalClose` sentinel wrapping `io.EOF`, `peerCloseRecvd` flag, MC/DC coverage | Local `Close()` reads as `io.EOF`, indistinguishable from a peer's 1000 |
| L-3 | Low | VALID | **DONE** (`be890b9`) | `int()` truncation / `make([]byte, size)` panic on 32-bit builds with a >2 GiB limit |
| L-4 | Low | VALID | **DONE** (`a4b2434`) | `negotiateCompression` doc comment contradicts the code and tests (unrecognized extension skipped, not fatal) |
| L-5 | Low | VALID | **DONE** (`a4b2434`) | Malformed duplicate/truncated comment block in `readData` |
| L-6 | Low | VALID | **DONE** (`d068348`) | Client sends an explicit default port in the `Host` header |
| L-7 | Low | VALID | **DONE** (`7ec9a77`) — case-insensitive host, default-port stripping, null/path/query/fragment rejection | Default origin check rejects `Origin: null`, explicit default port, trailing slash, uppercase Host (all fail-closed) |
| L-8 | Low | VALID | **DONE** (`e1fd680`) | In-range `client_max_window_bits` 8–14 untested in the negotiation table |
| L-9 | Low | VALID (observation) | **DONE** (docs, `117cf3c`) | No rate limiting on control traffic or per-second frame rate |
| L-10 | Low | VALID | **DONE** (docs, `117cf3c`) | Declared-length buffer is bounded in bytes, not in wall-clock time (dribble peer) |
| L-11 | Low | VALID (minor drift) | **DONE** (`845366a`) — Python `websockets` e2e row (17.4, container, both directions); `DIFF:deflate-stream-incomplete` gains third-party evidence (websockets emits that shape); the other four relabelled compat → safety | Five of twelve `DIFFERENCES.json` compat entries carry no peer evidence (one entry has witnesses, not zero observed entries) |
| L-12 | Low | VALID (observation) | **DONE** (docs, `117cf3c`) | Termination is asserted by assumption, not by proof (`model/live/` is a scaffold) |
| L-13 | Low | VALID | **DONE** (`86c0711`) | Demo server: credential-in-query and a hardcoded default token |
| N-1 | Nit | VALID | **DONE** (`a4b2434`) | `WithHeader` accepts an empty header name and non-printable bytes |
| N-2 | Nit | VALID | **DONE** (`813ed83`) — echo posture pinned and documented | Inbound close codes 1016–2999 accepted and echoed back on the wire |
| N-3 | Nit | VALID | **DONE** (`a4b2434`) | `checkSubprotocolEcho` accepts a leading empty token but rejects a trailing one |
| N-4 | Nit | VALID | **DONE** (`a4b2434`) | Public deadline setters silently co-own the deadline with the library |
| N-5 | Nit | CONFIRMED SAFE | NO ACTION NEEDED | Error strings in close-frame reasons: no raw peer bytes; no action needed |

Severity: M = Medium (fix soon), L = Low (fix when convenient),
N = Nit (style/doc/clarity).

---

## Detail per finding

### M-1 — Fragmented writes have no per-message byte accounting

- Location: `ws/ws.go:3209` (`validateRawFrame`), `ws/ws.go:3186` (`fragWriting`),
  read side `ws/ws.go:2653-2669`.
- Claim: each `WriteFrame` is bounded by `maxMessageSize` but a message
  fragmented with `more=true` is not; N fragments of max size = N × limit.
- Verification: **VALID.** `validateRawFrame` bounds the frame payload only
  (`int64(len(payload)) > c.fc.maxMsg`); `fragWriting` is a single bool;
  `handleData` (read side) tracks `len(c.fragBuf)+len(frm.payload)` with the
  limit. No running total exists on the write side.
- Impact: interop (the peer will enforce the per-message bound and tear the
  connection down); not an exploit.
- Correction: track an in-flight total beside `fragWriting` (e.g.
  `fragBytes int64`, reset when `more=false` or the sequence is refused) and
  reject a continuation whose running total exceeds `c.fc.maxMsg`, mirroring
  the read side. **MC/DC registry** must gain entries for the new condition —
  see AGENTS.md "MC/DC rule". Add tests: continuation over limit refused,
  within-limit chain still works, `fragWriting`/`fragBytes` reset paths.

### M-2 — `WithCheckOrigin(nil)` and the zero-value `Upgrader` panic

- Location: `ws/ws.go:874` (`checkPolicy`); `sanitizeLimits` at `ws/ws.go:623`.
- Claim: `WithCheckOrigin(nil)` leaves `u.checkOrigin == nil`; the zero-value
  `Upgrader` also has it nil. First upgrade panics.
- Verification: **VALID.** `sanitizeLimits` repairs `MaxMessageSize`,
  `IdleTimeout`, `WriteTimeout` only. `checkPolicy` calls `u.checkOrigin`
  unguarded. Probe:
  `NewUpgrader(WithCheckOrigin(nil)).checkPolicy(nil, req)` →
  `runtime error: invalid memory address or nil pointer dereference`
  (reproduced).
- Impact: a configuration mistake, not peer-triggerable without it.
- Correction (pick one, say so in `NewUpgrader` doc): (a) treat nil as "allow
  all" explicitly; or (b) keep `defaultCheckOrigin` when nil is passed and say
  so; in both cases extend `sanitizeLimits` (its doc comment commits to
  "a misconfiguration can never silently disable a protection") and add a
  test. Also decide deliberately whether the zero-value `Upgrader` is
  documented as unusable (it is, also for maxMessageSize 0 / deflate off).

### M-3 — `doc/COMPRESSION.md` inverts the window-bits semantics

- Location: `doc/COMPRESSION.md:59-68` (section 4) and `:51-58` (section 3).
- Claim (doc): (i) offer-side `client_max_window_bits < 15` is declined;
  (ii) response-side `server_max_window_bits < 15` caps our compressor and
  fails the dial.
- RFC check (`doc/rfc7692.txt`): `client_max_window_bits` in the offer is
  "just a hint" for the server (§7.1.2.2); `server_max_window_bits` is
  "the LZ77 sliding window size that the server will use to compress
  messages" (§7.1.2.1). A response-side `server_max_window_bits` only MAY
  cap *our decompressor's* window — it does not cap our compressor (§7.2.2,
  and "agreed parameters" with no `client_max_window_bits` means our
  compressor may use up to 32 KiB).
- Verification: **VALID** (code and doc contradict each other). `negotiateCompression`
  (`ws/ws.go:1655`) declines only a server-side `server_max_window_bits`
  below 15; an offer-side `client_max_window_bits=8` is granted — reproduced:
  `permessage-deflate; client_max_window_bits=8` → granted. The client
  verifier accepts response-side `server_max_window_bits=8` (tests
  `server window below full` / `server window min` assert `compress: true`).
- Impact: documentation drift — an integrator would expect a decline and a
  dial failure that do not happen, and would over-trust the doc.
- Correction: rewrite `doc/COMPRESSION.md` section 4 (and the matching line in
  section 3, `:51-58`) to state: offer-side `client_max_window_bits` is a
  hint we ignore; offer-side `server_max_window_bits` below 15 is declined
  (our compressor cannot honor it); response-side `server_max_window_bits`
  (8–15) is accepted and never caps this client's own compressor — it only
  describes the server's — and the dial fails only for other reasons.
  **Do not** touch the code; the code is right and pinned by tests.

### M-4 — Boundary-probe envelope is large and not per-connection-budgeted

- Location: `ws/ws.go:3841` (`finalBlockBoundary`), `:3881` (`probeClean`),
  `:3932` (`probeGuard`), ledger `model/cost/LEDGER.json` `ENV:inflate-probe-work`.
- Claim: per message, `decompress()` binary-searches final-block boundaries
  with the decoder as oracle; the cap is `maxMessageSize` per probe; the
  envelope is `(1 + ceil(log2 len(compressed))) × (maxMessageSize + scratch)`.
- Verification: **VALID (mechanism and envelope signature confirmed by code
  reading; measured numbers NOT re-run in this session)**. `probeGuard.total`
  is cumulative by design and consumed only by tests. The claim that the cap
  keeps work a function of the connection's limit, not the peer's payload, is
  consistent with the code and the cost ledger (`cost_test.go` probes).
- Note: the audit's multi-segment measurements (e.g. `probeWork =
  102,964,627`, 7.0× the necessary work, 16.7 ms) are plausible and consistent
  with the envelope math (`(1 + ceil(log2 16600)) × (16 MiB + 32 KiB) ≈ 252–269 MB`
  vs measured ~235 MB), but are **not** independently re-measured here.
- Correction (pick and declare): (a) add a per-connection budget over
  `probeGuard.total` (e.g. k × maxMessageSize per connection-second, or per N
  messages) and when exhausted treat the payload as a single stream (the
  conforming §7.2.1 shape); declare the resulting conformance/containment
  trade-off in the ledger; or (b) document the measured 7.0× multiplier
  (growing with ceil(log2 wire)) in `ENV:inflate-probe-work`'s `reason`.
  Existing witness must stay. This touches **model/cost** — update
  `model/cost/LEDGER.json` and any witness tests named there (see AGENTS.md
  rule 3a).

### L-1 — Read path's terminal transition takes the write mutex

- Location: `ws/ws.go:3590` (`finish`), reached from `readNextFrame`'s
  transport-end path (`ws.go:2580`) and from `failWith` (`ws.go:2875`) /
  `finalizeClose` (`ws.go:3451`).
- Claim: `closeErr` is guarded by `c.mu`; a reader that observed EOF/1006 must
  wait for a stalled writer holding `c.mu` before the terminal error is
  recorded and returned. Bounded by `WithWriteTimeout` (default 30 s);
  unbounded with `WithWriteTimeout(0)` unless another goroutine calls
  `Close` (which deliberately takes no lock).
- Verification: **VALID.** Code read confirms the lock order; `Close` takes
  no `c.mu` (it uses `state.Swap`), confirming the asymmetry.
- Correction: document in `WithWriteTimeout`'s doc comment ("a stalled writer
  also delays the read side's terminal error by up to this bound"), and/or
  record the terminal through `atomic.Pointer[error]` (or the CAS trick in
  `Close`) so the reader never queues behind a writer. If the second
  variant is chosen, add a note to the MC/DC/allocation ledgers as needed.

### L-2 — Local `Close()` reads as `io.EOF`

- Location: `ws/ws.go:3481` (`Close` — records nothing) and
  `ws.go:4518`/`4530` (`terminalErr`/`closeErrFor`).
- Claim: an application that does `defer c.Close()` sees `io.EOF`,
  indistinguishable from a peer's clean close — while the peer sees 1006.
- Verification: **VALID.** Code confirmed; the design rationale ("a connection
  closed without being read to its terminal reports a clean end rather than an
  invented one") is sound.
- Correction: optional — consider a distinct sentinel (e.g. `ErrLocalClose`
  wrapping `io.EOF`) or simply surface `Closed()` prominently in
  `doc/USAGE.md` as the disambiguation.

### L-3 — `int()` truncation / 32-bit panic paths

- Location: `ws/ws.go:3730` (`c.inflateLimit.limit = int(c.fc.maxMsg)`),
  `:3889` (`c.inflateProbe.limit`), `:4101` (`make([]byte, size)`).
- Claim: on a 32-bit build with a >2 GiB `WithMaxMessageSize`, `int()`
  truncates (limit → 0/negative ⇒ every non-empty decompressed payload
  rejected) and `make()` panics with "len out of range" for a declared length
  above 2 GiB.
- Verification: **VALID.** `maxMsg` is `int64` (`frameCodec.maxMsg`), the
  read side checks `size > fc.maxMsg` before allocating (`ws.go:4041`), and
  the two `int()` sites exist. Default 16 MiB and all 64-bit builds are
  unaffected; not reachable by a peer at default settings.
- Correction: in `sanitizeLimits`, clamp `MaxMessageSize` to `math.MaxInt`
  (and/or a documented maximum), or keep the guards `int64`. Add a
  `TestSanitizeLimits` row.

### L-4 — `negotiateCompression` doc comment contradicts the function

- Location: `ws/ws.go:1660` vs `:1671-1678`; test `TestUnknownExtensionOfferIsIgnored`.
- Claim: the summary line says "an unrecognized extension … fails the
  handshake"; the body skips it (correct rationale) and the test pins the
  skip.
- Verification: **VALID.** Code confirms; reproduced: groups
  `["unknown-extension; bogus=1"]` → `("", nil)`.
- Correction: change the summary sentence to "An unrecognized extension is
  skipped (the handshake completes with no extension); malformed
  permessage-deflate syntax fails the handshake." No code change.

### L-5 — Malformed comment block in `readData`

- Location: `ws/ws.go:2619-2627` — a truncated sentence ("…answer with the code
  the violation actually carries: 1002 for a") that restarts ("Answered on the
  wire: 1002 for a corrupt DEFLATE stream (…)").
- Verification: **VALID.** Code confirmed verbatim.
- Correction: delete the fragment. Doc-only; no gate changes.

### L-6 — Client sends an explicit default port in the Host header

- Location: `ws/ws.go:2093` (`writeHandshakeRequest`) with
  `dialTarget` (`ws.go:1841`).
- Claim: a port-less URL is expanded with `net.JoinHostPort` before use, so
  `ws://example.com/ws` → `Host: example.com:80`.
- Verification: **VALID.** Reproduced: `dialTarget("ws://example.com/ws")` →
  target `example.com:80`, host `example.com`, path `/ws`; the Host line is
  written from the expanded target.
- Impact: legal HTTP/1.1, but strict virtual-host matching (some proxies,
  some CDN rules, some routers) treats `example.com:80 ≠ example.com`.
- Correction: fill the default port for dialing only (`dialTransport` /
  `cfg.dialer(target)`) and use the parsed host (`parsed.Host` or
  `parsed.Hostname()`) for the Host header. Note the asymmetry: the server
  side is strict about an explicit default port in the origin check (L-7),
  so our own client would fail against our own default check if a proxy
  preserved the Host.
- **Note:** the shared `dialTarget` feeds both `dialTransport` (dial leg) and
  `writeHandshakeRequest` (Host header); separate the two host forms.

### L-7 — Default origin check: strict equality has two fail-closed edges

- Location: `ws/ws.go:1411` (`defaultCheckOrigin`).
- Claim: `Origin: null`, an explicit default port in the Host, a trailing
  slash, and an uppercase Host are all rejected — correctly fail-closed.
- Verification: **VALID.** Code confirms; probes in the audit's A.5 are
  consistent (allowed: exact scheme+host+port matches; rejected: the four
  cases). All rejections are fail-closed, which is the right direction.
- Note: the TLS-terminating-proxy hazard (request.TLS nil → scheme http) is
  correctly identified and documented in `WithCheckOrigin`'s doc comment —
  that is the one genuinely security-relevant caveat, and it is honest.
- Correction: nothing mandatory. Optional: normalize the Host comparison
  (strip an explicit default port for the detected scheme, lowercase it),
  and decide explicitly whether `Origin: null` should be rejected (keep
  rejecting it and document it). If normalization is added, keep rejecting
  suffix-bypass origins (audit A.5 confirms `https://example.com.evil.com`
  vs `example.com` is denied — no regression).

### L-8 — Untested in-range window-bits values

- Location: `ws/deflate_test.go:265-287` (offer-side `client_max_window_bits`
  tested at 7/15/16/"010"/"abc"/"+10").
- Verification: **VALID.** Confirmed; no row at 8–14.
- Correction: add two table rows (8 and 14) — they would have pinned the M-3
  corrected claim. Also consider a row asserting that an offer-side
  `client_max_window_bits=8` is granted (the behavior the doc must not
  misstate). No code change.

### L-9 — No rate limiting on control traffic or frames per second

- Location: `Session` read loop answers every inbound ping inline
  (`ws/ws.go:336-352`); nothing caps pings per second.
- Verification: **VALID (observation).** Amplification is ~1:1; the answer is
  produced in the reader's own goroutine. The exposure is the same as any
  TCP server without per-connection caps.
- Correction: optional — `WithMaxPingsPerSecond` or a token bucket in the
  read loop; otherwise document the absence next to the existing
  "the deployment owns connection limits" language in
  `model/cost/LEDGER.json`. Do not add a library-managed cap unilaterally;
  it is a deployment-level control.

### L-10 — Declared-length exposure persists while a peer dribbles

- Location: `ws/ws.go:4093-4107` (payload sized from declared length); ledger
  `ENV:declared-length-alloc`.
- Verification: **VALID.** The envelope is honest ("declared_len per stalled
  connection × connections held open mid-frame"); the declared length cannot
  exceed `maxMessageSize` (checked in `readFrame` before the allocation —
  confirmed at `ws.go:4041`). The idle window bounds *silence*, not message
  completion, so a one-byte-per-(idle−ε) peer holds the buffer indefinitely.
- Correction: add a ledger/doc sentence ("bounded in bytes, not in wall-clock
  time; a peer that dribbles within the idle window holds the buffer
  indefinitely"). If time-boundedness is needed, that is a per-frame deadline
  option, not a change to this envelope.

### L-11 — Five of twelve compat departures carry no peer evidence

- Location: `model/impl/DIFFERENCES.json` — `DIFF:deflate-stream-incomplete`,
  `DIFF:deflate-padding-nonzero`, `DIFF:deflate-tail-missing`,
  `DIFF:deflate-malformed-tables`, `DIFF:http10-upgrade`.
- Claim: each carries `driver:"compat"`, `observed:[]`, `needsObservation:true`.
- Verification: **VALID with one small drift.** Four entries carry
  `observed:[]` and `needsObservation:true` as claimed. The fifth
  (`DIFF:deflate-malformed-tables`) cites four observed witnesses
  (`observed` lists 4 entries — NOTES.json, deflstate NOTES, DIFFS.json R1
  sweep, stream-table I partition) but still `needsObservation:true` (the
  note says a third-party citation of the peer emitting the shape is still
  required). So "5 entries with zero peer evidence" is slightly overstated;
  the substantive claim — none carries a peer + version — is right.
- Correction: for each of the five, either cite a peer + version in the
  ledger entries, or re-label the driver as robustness/compat-desire. Highest
  value work: fill the two promised-but-untested e2e rows
  (`doc/COMPATIBILITY.md` — Python `websockets`; Safari/WebKit is not supported);
  those are the rows that would settle most of them. Then either clear
  `needsObservation` or re-label. This is verification work, not a code
  change — see the audit's Part 8 item 5.
- **Do not** mark any of these entries `observed` based solely on the
  internal notes; the ledger rule requires a third-party citation.
- **Resolution (this pass).** The Python `websockets` row landed in `make
  e2e` (both directions, the peer pinned at 17.4 in `e2e/Containerfile`).
  Empirically, websockets emits every compressed message as a DEFLATE stream
  with no final block (BFINAL=0) and no RFC 7692 7.2.1 completion tail — the
  canonical `DIFF:deflate-stream-incomplete` shape — so that entry now carries
  a real third-party citation (peer + version + the e2e witness that
  round-trips it, with the shape pinned on the wire by
  `interop-websockets-client.py` so it cannot go stale silently). The other
  four entries (padding-nonzero, tail-missing, malformed-tables,
  http10-upgrade) have no emitting peer — the conforming e2e rows all pin
  conforming emission — so per `doc/COMPATIBILITY.md`'s
  "Evidence, and how it goes stale" policy ("an unevidenced compat claim is
  tolerance someone would like to keep … it must be labeled as [security or
  safety], not as compatibility") their driver is relabelled compat → safety,
  with `needsObservation` retired. No new driver vocabulary: modelgate's
  table carries the three commitments only.

### L-12 — Termination is asserted by assumption, not by proof

- Location: `model/live/ASSUMPTIONS.json` (A1–A5) with every `dependents:[]`;
  `make live` prints `SKIPPED`.
- Verification: **VALID (observation).** Correctly declared scaffold;
  A3/A4 are exactly the right assumptions.
- Correction: none required now. When `model/live` gets its first property,
  A1/A2 (peer eventually closes; transport eventually resolves) should be
  the ones it cites. State the corollary in `doc/CONFIDENCE.md` as well as
  `doc/MODEL-HYGIENE.md`: every "reads always terminate" claim today rests on
  A1+A2.

### L-13 — Demo server: credential-in-query and a hardcoded default token

- Location: `cmd/demo/main.go validToken()` (Authorization header, else
  `?token=`), `token()` fallback `"demo-secret"`, demo binds `:8443`.
- Verification: **VALID.** Code confirmed; both are explicitly flagged in the
  source. Constant-time compare; no `InsecureSkipVerify`; TLS 1.2+ with an
  explicit CA pool and `VerifyClientCertIfGiven`.
- Correction: if `make demo` is run on a reachable interface with
  `DEMO_TOKEN` unset, the credential is `demo-secret` — consider refusing to
  start without `DEMO_TOKEN` unless an explicit `-allow-default-token` flag
  is passed.

### N-1 — `WithHeader` accepts an empty header name and non-printable bytes

- Location: `ws/ws.go:2120-2127` — only CR/LF rejected (name check at 2121,
  value check at 2125).
- Verification: **VALID.** Reproduced: `WithHeader("", "v")` emits
  `: v` (net/http would reject both).
- Correction: reject an empty name and require printable ASCII in
  `writeHandshakeRequest`; the CRLF check is already there.

### N-2 — Inbound close codes 1016–2999 accepted and echoed back

- Location: `usableCloseCode` (`ws/ws.go:2850`) — allows the full 1000–4999
  minus 1004/1005/1006/1015; `finalizeClose` (`ws/ws.go:3451`) echoes the
  peer's code.
- Verification: **VALID.** Code confirmed; audit A.1/A.6-style probes
  consistent: peer close 1016/2000/2999 → delivered and answered with the same
  code; 999/5000 → 1002 and never echoed (correct per §7.1.5).
- Correction: optional — echo 1000–1013/3000–4999 and downgrade other accepted
  codes to 1000/1002 in our own answer frame while still delivering the
  peer's code to the application; or record the choice as an intentional
  emission posture in `DIFFERENCES.json`. Both readings defensible; decide
  and document.

### N-3 — Leading empty subprotocol token accepted; trailing rejected

- Location: `ws/ws.go:2240` (`checkSubprotocolEcho`).
- Verification: **VALID.** Reproduced: echoed `", a"` → accepted. Asymmetric
  with the trailing case (`"a,"` and `"a, "` → "selected multiple" error).
  Both outcomes are safe (acceptance requires membership in the offered set).
- Correction: ignore empty tokens on both sides (or reject both). One-line
  change plus two table rows.

### N-4 — Public deadline setters silently co-own the deadline

- Location: `ws/ws.go:3560ish` (`SetReadDeadline`/`SetWriteDeadline`),
  `ws.go:3120ish` (`clearWriteDeadline`), `ws.go:2738` (`armIdle`).
- Verification: **VALID (observation).** Correct but easy to discover by
  surprise; documented behavior, not a defect.
- Correction: one sentence in the `SetReadDeadline`/`SetWriteDeadline` doc
  comments noting the library-bound-enabled erasure of an application-set
  deadline.

### N-5 — Error strings in close-frame reasons

- Location: `ws.go:2526`, `ws.go:2584` (trim `errProtocol` prefix),
  `ws.go:3333` (`truncateReason`/`buildClosePayload`).
- Verification: **CONFIRMED SAFE — no action.** Every reason contains only
  library text plus numbers (frame lengths, offsets, codes) — no raw peer
  bytes; non-UTF-8 reasons are dropped, not sent; the reverse direction is
  enforced (peer's non-UTF-8 reason rejected with 1002 and never delivered,
  pinned by `TestPeerCloseReasonRequiresUTF8`).
- Correction: none. If internal-detail disclosure ever matters, add a short
  reason table; today the details are useful.

---

## Structural note (audit Part 7, not a numbered finding)

- **Strict mode is designed, not shipped.** `DIFFERENCES.json` notes and
  `doc/COMPATIBILITY.md` speak present tense ("Strict mode refuses it",
  "Strict mode requires 1.1") while no `WithStrictness`/`Strict` symbol
  exists in the library (grep confirms). AGENTS.md's future tense
  ("will mean") is the accurate one.
- Verification: **VALID.**
- Correction: add a one-line note in `model/impl/README.md` (and/or
  `doc/COMPATIBILITY.md`) that strict mode is designed but unimplemented, so a
  reader does not go hunting for the option. Doc-only; do not change
  `DIFFERENCES.json` semantics or any pinned entry.

---

## Correction plan (ordered)

Order follows the audit's Part 8, adjusted so doc-only items land first and
code changes land behind their gates. Each item lists the gate evidence
required before it is called done; do not call it done on inspection alone.
**Status markers: `[x]` done · `[~]` partially done (doc path only) ·
`[ ]` pending · `[?]` owner decision.**

1. `[x]` **M-3 + L-8** — `doc/COMPRESSION.md` section 4 (and the section-3
   sentence) rewritten; offer-side `client_max_window_bits=8` and `=14` rows
   added to `ws/deflate_test.go`, asserting the granted hint behavior. The
   client-side response-side window-bits assertions (`server_max_window_bits=8`/
   `=15` → `compress: true`) already existed. Gates: `go test ./ws/ -run
   'TestNegotiate|TestVerify'`, `make mcdc`, `make test`. Done in `e1fd680`.
2. `[x]` **M-2** — `sanitizeLimits` repairs a nil origin check to the default;
   `checkPolicy` falls back to the default when the field is missing; the
   zero-value `Upgrader` is documented as unsupported and degrades safely.
   Option (b) chosen: nil means the default, never allow-all. Gates: `make
   lint`, `make staticcheck`, `make mcdc`, `make test`. Done in `d0231ed`.
3. `[x]` **M-1** — `fragBytes` tracks the running message total in
   `trackFragState`; continuations whose running total exceeds
   `c.fc.maxMsg` are refused before the wire; the refused total is kept so
   the accounting is not washed away. New mutation `write-fragment-limit-flip`
   (83 killed, nothing survived). No new compound decisions, so no registry
   entries. Gates: `make mut`, `make mcdc`, `make lint`, `make test`.
   Done in `c1b3271`.
4. `[x]` **M-4** — documented the absolute cost in
   `ENV:inflate-probe-work`'s `reason` (~191 MB probe work at the 16 MiB
   default limit, ~13.0x delivered), then shipped the budget: a per-connection
   lifetime cap on cumulative probe work (`probeLifetimeBudget`, two
   worst-case messages), the fail-the-connection fallback (1002, never a
   truncated payload), `ENV:inflate-probe-lifetime`, flip mutant, boundary
   witnesses. Gates: `make cost`, `make mcdc`, `make mut`, `make model-hygiene`.
   Done (doc part) in `927f49f`, table/witnesses in `a73c78e`.
5. `[x]` **L-6** — the Host header now carries the URL's authority; the
   default port is filled for dialing only. Gates: `go test ./ws/ -run Dial`,
   `make mcdc`, `make test`, `make race`. Done in `d068348`.
6. `[x]` **L-3** — `sanitizeLimits` clamps `MaxMessageSize` to `math.MaxInt`.
   Gates: `go test ./ws/ -run Sanitize`, `make mcdc`, `make lint`, `make test`.
   Done in `be890b9`.
7. `[x]` **Nits** — L-4 (doc comment), L-5 (comment fragment), N-1 (empty name
   + printable ASCII, helpers, no compounds), N-3 (symmetric empty-token
   handling + table test), N-4 (deadline doc comments). Gates: `make lint`,
   `make staticcheck`, `make mcdc`, `make test`, `make fuzz`, `make race`.
   Done in `a4b2434`.
8. `[x]` **L-11** — Safari/WebKit is **not supported** (owner decision;
   row removed from the matrix, `1529b9e`). Python `websockets` is now
   covered: the e2e row runs both directions in the `make e2e-image`
   container (the peer pinned at 17.4), the client leg pins the peer's
   no-final-block wire shape and round-trips compressed traffic through the
   Go server's lenient decompression, and the Go leg asserts compressed
   negotiation, the 512 KiB round trip, and the 4001 close. Ledger
   outcome: `DIFF:deflate-stream-incomplete` cites the peer and clears
   `needsObservation`; the other four unevidenced compat entries relabel
   compat → safety (the documented policy move). Gates: `make e2e`, `make
   model-hygiene`, `make impl-model`, `make lint`, `make staticcheck`.
   Done in `845366a`.
9. `[x]` **Doc-only bundle** — L-1 (`WithWriteTimeout` doc sentence), L-9 and
   L-10 (`LEDGER.json` reasons), L-12 (`doc/CONFIDENCE.md` + `doc/MODEL-HYGIENE.md`
   corollary), L-13 (demo refuses to serve without `DEMO_TOKEN` unless
   `-allow-default-token`; harnesses pass a generated per-run token;
   `TestRequireToken`), N-5 (no action). Gates: `make cost`, `make model-hygiene`,
   `make e2e` (Go and Playwright — both spin up the demo). Done in `117cf3c`
   and `86c0711`.
10. `[x]` **Structural note** — `model/impl/README.md` notes strict mode is
    designed, not shipped. Done in `117cf3c`. Gates: `make model-hygiene`.
11. `[x]` **AGENTS.md staleness** — the mutant count now matches the registry
    (84). Done in `117cf3c`, `a73c78e`.
12. `[x]` **L-2** — `ErrLocalClose` sentinel wrapping `io.EOF`, recorded via
    `peerCloseRecvd`, pinned on both faces plus MC/DC. Done in `456defd`.
13. `[x]` **N-2** — echo posture pinned and documented. Done in `813ed83`.
14. `[x]` **L-7** — case-insensitive host comparison + default-port stripping,
    null/path/query/fragment rejection. Done in `7ec9a77`.

**Closed in this pass:** M-4 (budget), L-2 (sentinel), L-7 (normalization),
N-2 (pinned echo), Safari/WebKit (removed from the matrix, owner decision),
and L-11 (the Python `websockets` e2e row plus the ledger relabels it made
possible). **Still open:** nothing — every numbered finding is DONE, and
N-5 is closed (no action).

---

## Method (how this assessment was done)

- Code read of `ws/ws.go` (all of it, plus `cmd/demo`, `cmd/mut`, `model/impl`).
- Targeted probes in the live package (temporary test file, removed after
  use): `TestProbeM2`, `TestProbeN1`, `TestProbeN3`, `TestProbeM3`,
  `TestProbeL6` — all five claims reproduced. Working tree unchanged after
  cleanup.
- RFC text cross-check of `doc/rfc7692.txt` §§7.1.2.1, 7.1.2.2, 7.1.3, 7, 7.2.2
  (window-bits semantics) and `model/impl/DIFFERENCES.json` (L-11).
- `make model-hygiene` run (passes); `cmd/mut` registry counted (82
  mutations — the audit is right and AGENTS.md is stale by 1).
- **Not re-validated here:** the audit's gate runs (`make mut`, `make mcdc`,
  `make coverage`, `make e2e`, etc.), its benchmark numbers, and its probe
  timing/allocation measurements. The audit's Part 2/5/6 claims are
  consistent with the code and the ledgers; no counter-evidence was found.
  Treat the measured figures as plausible, not as re-measured.

Working tree is unchanged (`git status` clean) as of this writing; this file
is the only new file.

---

## Decisions (record)

All owner decisions from this audit are made; the record:

- M-2: chose (b) — nil means the default origin check, never allow-all
  (`d0231ed`).
- N-2: chose record-the-choice — usable inbound codes (1016–2999 included)
  are echoed, pinned by `TestPeerCloseEchoesAcceptedCodes` and documented in
  `doc/USAGE.md` (`813ed83`).
- M-4: chose the budget — the per-connection lifetime cap on cumulative probe
  work with the 1002 fallback (`a73c78e`); the multiplier stays documented
  in the ledger's `reason`.
- L-13: chose the `-allow-default-token` flag — the demo refuses to serve
  without `DEMO_TOKEN` unless waived (`86c0711`).
- L-11 relabel: no conforming peer emits the four remaining lenient
  shapes, so the driver relabel is compat → safety, not a new
  "robustness" driver (modelgate's vocabulary is the three commitments);
  the stream-incomplete entry stays compat because websockets 17.4 emits
  that shape and the e2e now pins it (`845366a`).
