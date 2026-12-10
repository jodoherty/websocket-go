# What "compatible" means

Compatibility is priority 1 (`AGENTS.md`), so the word has to be checkable rather
than aspirational. It means:

> **This implementation accepts every inbound frame shape produced by the peers in
> the matrix below at the versions listed, without weakening any RFC MUST.**
> Outbound emission is strictly conforming in every mode — tolerance is a property
> of *reception*, never of what we send.

Three consequences worth stating explicitly:

- **Third-party peers only.** Nothing is owed to pre-1.0 versions of this library.
  A posture that rejects wire an older release of *this* code accepted is not a
  compatibility event; a posture that rejects what Firefox or Node `ws` sends is.
- **Emission is never a dial.** If strict mode changed what we send, we would be
  tuning our output to hypothetical peers. The close-frame answers added in
  v0.11.0 are conformance, not strictness: 1002 and 1009 are what the RFC asks an
  endpoint to send.
- **Tolerate shapes, never meanings.** Accept bytes liberally; do not tolerate
  ambiguity about *what the protocol is*. RSV1 without negotiation, a subprotocol
  we did not select, an extension we do not implement: those change what the two
  sides believe they are doing, and the RFC already answers them, so they are
  conformance questions rather than tolerance dials.

## What is measured today

`make e2e` and `make e2e-connect` establish compatibility with:

| peer | direction | evidence |
|---|---|---|
| Go (this library) ↔ Go | both | `e2e/e2e_test.go` |
| Node `ws` | both | `e2e/e2e_test.go`, `interop-node-{client,server}.mjs` |
| Python `websockets` 17.4 (pinned in `e2e/Containerfile`) | both | `e2e/e2e_test.go`, `interop-websockets-{client,server}.py` (the peer runs in the `make e2e-image` container) |
| Chromium | both | `e2e/tests/ws.spec.ts` (echo, subprotocols, binary, bearer, mTLS, compression, close codes) |
| Firefox | both | same suite |
| `x/net/http2` extended CONNECT (RFC 8441) | client → us | `e2e/h2` |
| `quic-go` HTTP/3 extended CONNECT (RFC 9220) | client → us | `e2e/h3` |

## The peer sets

Which rows are **promised** (behavior we will not break; a default tightening that
breaks one is a compatibility regression under priority 1) and which are
**best-effort** (we test them where we can, and strict mode may refuse) is an owner
decision. The proposal below is marked as such until it is confirmed:

| peer | proposed status | covered by CI today |
|---|---|---|
| Chromium, Firefox | promised | yes (Playwright) |
| Node `ws` | promised | yes |
| Python `websockets` | promised | yes (the pinned release in `e2e/Containerfile`) |
| Java (Tomcat, Jetty) | best-effort | no |
| .NET `ClientWebSocket` | best-effort | no |
| libwebsockets, Autobahn fuzzcases | best-effort | no (Autobahn reports would be pinned, not re-run) |
| `golang.org/x/net/websocket` (legacy masking posture) | best-effort | no |

Safari / WebKit is **not supported** (owner decision): the row is removed from
this matrix, not silently treated as best-effort. Revisiting it means an
explicit owner decision that re-adds the row, not a silent gap.

Filling the "no" cells is harness work in `e2e/`, which may import anything — the
stdlib-only rule binds `ws/ws.go` alone. The Python cell was filled exactly that
way (`e2e/Containerfile` pins the peer release; `make e2e` builds the image and
the Go suite runs both legs), so a JVM peer would cost a container, not an
architectural compromise.

## Evidence, and how it goes stale

Every `compat` departure in `model/impl/DIFFERENCES.json` carries `observed:` — a
test, a trace, or a peer and version — or sets `needs_observation: true` to admit it
has none. `cmd/modelgate` requires one or the other, which is what keeps "we accept
this for compatibility" from becoming permanent folklore:

- An **unevidenced** compat claim is tolerance someone would like to keep. It is a
  legitimate call under security or safety, and it must be labeled as one, not as
  compatibility.
- A **stale** observation (a peer shipped a fix) means the acceptance path is now
  decoder surface with no beneficiary — the first candidate for strict mode, and
  the reason the entries cite versions rather than names.
- The **matrix row is the reference**, so "compatible" is bounded by what we have
  observed rather than by a universal claim nobody can test. Where the corpus is
  silent, robustness comes from the fuzz targets (`ws/fuzz_test.go`) — which is a
  statement about not crashing, not about accepting.
