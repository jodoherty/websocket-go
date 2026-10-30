# The frame-reassembly machine: RFC 6455 → state machine → traces

This is the model-based validation suite for the WebSocket frame-reassembly
path. It transforms the RFC 6455 read path into an explicit state machine,
encodes that machine independently in nuXmv, generates minimal frame traces
from it, and replays the traces against a live `RawConn` in Go. The goal is
to pin the receiver's frame-level behavior — the part that is most
stateful and most likely to harbor correctness bugs — with traces derived
from the RFC, not from observed implementation behavior.

## Pipeline

```
RFC 6455 §5–§7 (+ RFC 3629 §3–§4 for UTF-8 boundaries)
        │  careful transformation (this document + gen/common.py)
        ▼
   utf8bound.py         the exact RFC 3629 boundary machine over fragment
        │               boundaries (shared: also the RSV1 machine's)
   common.py            the transition function trans(state, frame)
        │               — single source of truth (text-fragment UTF-8
        │               delegates to utf8bound)
        ├──► gen_model.py      → SMV model (nuXmv encoding, IVAR peer)
        ├──► check_props.py    → P1/P2/P6/completeness/encoding (pure Python)
        ├──► gen_traces.py     → minimal frame traces (BFS) + nuXmv
        │                         reachability cross-check → JSON
        ├──► check_traces.py   → trace ↔ model consistency (pure Python)
        ▼
   ws/testdata/mbt/*.json   committed traces
        ▼
   ws/mbt_test.go           replays each trace against a RawConn
```

`common.py` is the one authoritative artifact. The SMV model is *generated*
from it (so the two encodings cannot drift), and the traces are generated
from it. Text-fragment UTF-8 is not re-derived here: the fragment states
carry the shared boundary machine's state, so the §5.6 check at completion
is exactly "the boundary is at a code-point boundary". nuXmv plays two roles: an independent re-encoding of the model
(reachability cross-check in `gen_traces.py`) and a property oracle
(`make model` cross-checks reachability; the safety properties are checked
exhaustively in Python because they are properties of the transition
function, not of reachability). The nuXmv 2.2 user manual is included at
`model/doc/nuxmv-user-manual.{pdf,txt}` for reviewer reference.

## The machine

### States

| state | meaning |
|---|---|
| `IDLE` | not in a message |
| `FGB{n}` | accumulating a **binary** fragment, `n` tokens so far (0..3) |
| `FGT{n}<S>` | accumulating a **text** fragment, `n` tokens so far, suffix `<S>` = the shared UTF-8 boundary machine's state for the accumulated bytes (see below) |
| `TERM` | terminal (absorbing) |

The message-size limit in the model is 3 tokens (`MAXMSG`), so fragment
counts top out at 3 and any further accumulation overflows; count 0 is a
real state (RFC 6455 §5.5 allows an empty payload, so a fragment may start
empty).

The `<S>` suffix is the shared UTF-8 boundary machine (`gen/utf8bound.py`,
the exact RFC 3629 §3/§4 state machine, 10 states): no suffix is `CLEAN`
(a code-point boundary), `B` is `BROKEN` (an unrepairable byte), and the
other suffixes (`W`, `E0`, `P3`, `ED`, `F0`, `P4`, `F4`, `K2`) are its
pending states (the accumulation ends mid-rune). The suffix exists because
RFC 6455 §5.6 validates the *whole* (concatenated) text message, so a
fragment must remember where its bytes stand in that machine — a peer can
split an invalid UTF-8 sequence across frames to defeat a per-frame check,
or split a *valid* one (a fragment may legally end mid-rune).

Over this machine's alphabet the reachable suffixes are exactly `CLEAN` and
`BROKEN` (every payload is either complete code points or carries an
unrepairable byte): the legacy two-state B dimension is a sound projection
of the shared machine, and `check_props.py` pins that (P6). The pending
suffixes are live states of the model (total, deterministic, in the SMV
encoding) and become reachable when the alphabet grows — which is the
RSV1 / compressed-message machine, where a decompressed chunk may end
mid-rune by construction.

### Events (the peer's frame alphabet)

Each event is a symbolic frame; `gen/common.py:encode_frame` gives the
concrete bytes (side-specific masking: a server under test receives masked
frames, a client under test receives unmasked ones, RFC 6455 §5.1).

- well-formed data / continuation: `text1`, `text0`, `text0ff`, `bin0`,
  `bin02`, `cont0`, `cont02`, `cont1`, `cont12`, `contff`, `textbad`, and
  the empty-payload shapes `bin0e`, `text0e`, `cont0e`, `cont1e`
- well-formed controls: `ping`, `ping1`, `pong`
- well-formed closes: `close1000`, `close1000r`, `close3000`, `closeempty`
- close-code faults: `close999` (unusable), `close1005` (must-not-set),
  `close1byte` (one-byte payload), `closebadutf8` (non-UTF-8 reason)
- header / opcode faults: `badop` (reserved opcode), `rsv1` (RSV1 without
  permessage-deflate), `rsv23` (RSV2/3 set), `maskbad` (masking violation),
  `len16nonmin` / `len64nonmin` (non-minimal length form), `ping0`
  (control not FIN), `pingbig` (control payload >125), `big` (frame > limit)
- transport end: `eof` (the transport ended at a frame boundary), `eof-trunc`
  (it died mid-frame)

The two abrupt-end concretizations are now separate classes, each with its own
axis marker (`# axis eof-trunc — RFC 6455 7.1.5`, re-baselined by
`make model-axes`): `eof` encodes to the empty stream (an `io.EOF` at a read
boundary), `eof-trunc` to a frame cut off in flight -- a binary header
promising 128 payload bytes with zero bytes arriving (the
`io.ErrUnexpectedEOF` shape: the next read ends short at a nonzero length,
mid-header, mid-mask-key or mid-payload). §7.1.5 turns on the absent Close
frame and nowhere on where the bytes stopped, so the RFC-strict model resolves
both classes to the same terminal (1006) -- the collapse the single class
used to carry is now an explicit, swept agreement between the M_R and M_I
readings. The implementation-layer choice is the 1006 resolution itself
(`DIFF:abrupt-end-1006`: a transport that dies mid-frame resolves to 1006
rather than a raw read error with no close code), pinned in Go
(`TestAbruptEndResolves1006AtEveryTruncationPoint`, `ws/protocol_test.go`;
`isTransportEnd` is the single place where the two Go error shapes become one
status).

### Transitions (check order per frame)

Within a single frame the receiver checks, in order: (1) header rules —
RSV2/3, RSV1-without-extension, masking, non-minimal length, control-FIN,
control-size, single-frame size (RFC 6455 §5.2, §5.5, §5.1); then (2) the
message-level rules — continuation-without-start, data-while-in-fragment,
cross-frame size, UTF-8 (RFC 6455 §5.4, §5.5, §5.6); then (3) close
resolution (§5.5.1, §7.4). A frame that trips a header rule never reaches
the message rules. The full transition table is `common.trans`; the
citations live in `common.FAULT_RFC`.

## Conformance layer: MUST / SHOULD / MAY

The RFC (RFC 2119 modalities) does not treat every obligation the same way,
and the model measures them differently, so the suite pins *conformance* —
not merely a behavior snapshot. Every terminal step records the close-frame
outcomes with a modality:

| modality | meaning in the RFC | test behavior |
|---|---|---|
| `must` | MUST / MUST NOT — a hard invariant | fails the test on mismatch |
| `should` | SHOULD — the recommended behavior | silent if met; a MAY-permitted alternative is a counted warning |
| `may` | MAY — a permitted deviation from the SHOULD default | a counted, assessable warning |

The canonical case is §7.1.7 (*Fail the WebSocket Connection*): on a
protocol violation the endpoint **MUST** close the connection and stop
processing data, **SHOULD** send a Close frame with an appropriate status
code, and **MAY** omit that frame "if it believes the other side is unlikely
to be able to receive and process the Close frame, due to the nature of the
error." So a protocol violation has two modeled outcomes — the SHOULD (send
the frame, e.g. 1002/1007) and the MAY (omit it, `wire: none`, a bare
protocol error) — and which one the implementation takes is what the trace
measures. Taking the MAY records a warning; taking the SHOULD is silent.

The MUST layer (a terminal error is returned, no more data is processed,
the delivered events are exactly right, the wire close code is legitimate)
is always asserted hard. Only the SHOULD/MAY layer produces warnings.

### The warning ledger and driving it to zero

Warnings are aggregated by a **stable ID** (one ID per root cause, so a
single code change clears every trace that shares it), checked against
`ws/testdata/mbt/NOTES.json` (the allowlist of *accepted* divergences, each
with its RFC basis and reason), and reported as one countable line
(`make mbt-report`). The suite is currently fully conformant to the SHOULD
layer:

```
MBT-WARNINGS: 0 (fully conformant to the SHOULD layer)
```

The gate is self-enforcing in both directions:

- a warning fires that `NOTES.json` does **not** accept → **fail** (a new,
  unassessed divergence); and
- a `NOTES.json` entry that **no longer** fires → **fail** (stale — the
  divergence was eliminated, so remove the entry).

To **eliminate** a warning: fix the implementation so it takes the SHOULD
outcome (the count drops), then remove the now-stale `NOTES.json` entry (the
build fails until you do, which is the pressure to keep the ledger minimal).
The goal is a ledger that shrinks to empty as the implementation converges
on the SHOULDs — and it is there: the one divergence this layer found
(message-level violations omitting the §7.1.7 SHOULD close frame) is gone,
because `ws.go` now sends the 1002 frame on those violations too.

## Properties

Checked by `make model` (pure Python, no container; the shared boundary
machine first, via `make utf8-model`):

- **P1 — wire close-code legitimacy.** The close code the machine transmits
  is always `0` (no close frame), a usable code in 1000–4999 (1004/1005/
  1006/1015 excluded), or the protocol-error 1002 / invalid-data 1007. An
  unusable or must-not-set peer close code is failed with 1002 and never
  echoed (§7.4). `closeempty` resolves to 1005 but must not set it on the
  wire.
- **P2 — terminal absorbing.** `TERM` never leaves once reached.
- **completeness.** `trans` is a total function over every (state, frame)
  pair — a gap would be a silent omission in the model.
- **encoding round-trip.** each frame encodes to exactly the byte length its
  header claims, on both sides.
- **P6 — projection.** Over this machine's alphabet, the boundary states
  reachable in text fragments are exactly {CLEAN, BROKEN}: the legacy
  two-state B dimension is pinned as a sound projection of the shared
  boundary machine. Extending the alphabet with lead-byte payloads must
  extend this property deliberately, not silently.

The shared boundary machine's own properties (B1–B7: totality, BROKEN
absorption, agreement with the RFC 3629 §4 acceptance sets, the hazard
corpus, composition, edge coverage, decoder cross-check) run in
`make utf8-model`, which `make model` depends on.

`gen_traces.py` additionally cross-checks, with the independent nuXmv
encoding, that every target transition is reachable (and that Python and
SMV agree on reachability).

## Trace generation

For each target transition `(FROM, FRAME)`, `gen_traces.py`:
1. finds the **minimal** frame sequence that fires it by BFS over the
   machine's non-terminal states (BFS ⇒ shortest script);
2. replays it through `trans` to compute the expected `ReadEvent` results
   (message payload reconstructed by concatenating the fragments);
3. cross-checks reachability against nuXmv;
4. emits one JSON trace per side (server, client).

Non-observable transitions (fragment accumulation with no event and no close
frame) get no dedicated trace: they are pinned as *prefixes* of the
completion traces, whose message payload asserts the accumulation was
correct.

## Behaviors the model pins (and why they matter)

These are behaviors the traces pin explicitly — items 1 and 3 are RFC 6455
obligations; item 2 is this library's `maxMessageSize` policy:

1. **Every protocol violation sends the SHOULD close frame.** Header
   violations (masking, RSV, non-minimal length, control size, single-frame
   size) and close-code violations answer with 1002; UTF-8 violations answer
   with 1007; and message-level violations (continuation-without-start,
   data-frame-while-in-fragment, cross-frame-size-overflow) also answer with
   1002, uniform with the rest — meeting the §7.1.7 SHOULD in every case.
   The model still records the §7.1.7 MAY (omit the frame on a
   state-corrupting error) as a permitted alternative, so the suite would
   warn if the implementation ever regressed to a bare teardown; today it
   takes the SHOULD everywhere, so the warning ledger is empty.
2. **`maxMessageSize` bounds every frame, including close frames** (project
   policy, not RFC). `maxMessageSize` is this library's limit, not an RFC 6455
   concept, so this is a project convention the traces pin — not an RFC
   obligation the model derives. The frame codec rejects any frame whose
   payload exceeds the limit, so a close frame with a reason larger than the
   limit is rejected with 1002. The model instantiates the limit at 3 bytes
   to exercise the overflow and reason-echo behavior with small frames.
3. **Per-message UTF-8 on fragments.** A text fragment is validated on the
   concatenated payload at completion, not per frame, through the shared
   RFC 3629 boundary machine: the message completes valid exactly when the
   boundary is at a code-point boundary. `FGT1 + contff` (0x41 then 0xff)
   fails with 1007, and a fragment already `BROKEN` fails on completion
   regardless of the final fragment. The pending boundary states (mid-rune
   fragment ends) are defined in the model but unreachable over this
   alphabet — P6 pins that, and they are the states the RSV1 / compressed
   machine will reach.

## Running it

```
make utf8-model   # pure Python: the shared RFC 3629 boundary machine (B1-B7)
make model        # pure Python: P1/P2/P6/completeness/encoding + trace↔model
make test         # replays the committed traces (in the normal suite)
make mbt-report   # print the MBT warning count (the assessable summary)
make mbt-gen      # regenerate the traces (needs the podman container);
                  # fails if the committed traces would change
make model-image  # build the nuXmv container (only when Containerfile changes)
```

`model`, `mbt-report`, and the MBT test run in the gate without any
container; only regeneration (`mbt-gen`) needs podman. The MBT test also
enforces the `NOTES.json` allowlist (fail on an unaccepted warning or a
stale entry), so `make mbt-report` is the quick way to *see* the count the
gate is enforcing. Regeneration is deterministic: the same model yields
byte-identical traces, which is what the `mbt-gen` idempotency check
enforces.

## Scope and follow-ups

This is the **frame-reassembly** machine only. Deliberately out of scope for
the pilot:

- the **close-handshake** state machine (who owes what, frames after close)
  — RFC 6455 §5.5.1, §7.1.5/7.1.7;
- the **handshake** (§4.x) — a one-shot validation table, already pinned by
  `vectors_test.go` / `protocol_test.go`;
- **permessage-deflate** (RFC 7692) — the RSV1 context and
  context-reset-on-protocol-error rules (a second machine, same trace
  vocabulary; its groundwork — the shared RFC 3629 boundary machine the text
  fragment states delegate to — is in place, and the pending boundary
  states it will reach are already defined and total in this model);
- **concurrency** — stays the race detector's job; the model is
  per-connection by construction.

The machine is `common.trans`; adding a machine means adding its states,
frame alphabet, transition rows, and (for the close-handshake) a
two-sided nuXmv encoding for the deadlock/liveness properties that a
one-sided trace replay cannot express.
