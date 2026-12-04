# The implementation model (M_I)

Two machines describe this protocol, and they answer different questions.

- **M_R — `model/gen/`** is the RFC read literally: RFC 6455, 7692, 1951, 3629,
  each transition citing its text. It is the *measure*, not the target. It may
  never be edited to match the code, only re-read against the RFC.
- **M_I — this directory** is this library's policy: the same states and the same
  alphabet as M_R, with the decisions in `DIFFERENCES.json` applied. It is the
  conformance target, and the implementation must match it **exactly**.

Two checking relations, in priority order (compatibility, security, safety, then
strict RFC conformance, then efficiency — see `AGENTS.md`):

| Relation | What it checks | How it fails |
|---|---|---|
| **R2** | the implementation conforms to M_I | any mismatch, no allowlist — zero warnings is the requirement |
| **R1** | M_I's departures from M_R are exactly the declared ones | an undeclared divergence, a stale declared one, or an entry with no driver/evidence |

R1 is *computed*: sweep every (state, input) through both evaluators —
`trans(state, frame, mode)` with `mode ∈ {rfc, impl}` — and the
transition either agrees or differs under a `DIFF:` id, in both
directions. One machine with a mode parameter, not two copies:
`model/impl/overlay.py` declares outcome overrides over `model/gen/`,
and the difference set is derived rather than hand-maintained. The
sweep is `make impl-model`, in the gate: `common` (1,702 cells, zero
differ — the reassembly machine matches the RFC literally, both
abrupt-end classes included), `close` (60 cells, zero differ — the
close-handshake machine's empty ledger is the computed claim: its
alphabet now carries the control/data input classes the
`DIFF:closing-control-writes` cells pin, swept in M_R/M_I agreement;
the other declared difference, `DIFF:abrupt-end-1006`, lives in the
reassembly machine's eof / eof-trunc classes), `deflate`
(29,316 cells, 1,167 differ under the two declared families above),
`deflstream` (the stream table's 65,792 rows, 5,376 differ under the
four families their spec faults name, pinned by check_deflstreamprops
I), and `deflstate` (the state machine's 91 witness cells, 24 differ
under the odd-shapes entry). What `cmd/modelgate` checks is the table's
integrity (every entry attributed, evidenced, uniquely named) and the
vocabulary of the machine-level divergence allowlists
(`ws/testdata/*/DIFFS.json`), so the derived set has something honest
to match.

## Dependency direction

`model/impl/` may import `model/gen/` read-only. Never the reverse: the RFC
machine learns nothing from our policy, and `make model-deletion` proves the five
RFC targets still pass with `model/impl/`, `model/cost/` and `model/live/` deleted. An abstraction change in `model/gen/` needs "the RFC can distinguish
these"; a policy change belongs here.

## The table

`DIFFERENCES.json` — one entry per departure.

- `driver` — which commitment the departure serves: `compat` (a third-party peer
  needs it), `security` (a malicious peer would otherwise win), `safety` (a
  non-malicious world would otherwise wedge, leak, or lose data). Required, and
  it is the whole justification story: a departure serving none of the three is
  an RFC-conformance deviation with no case to make.
- `pinned` — strict mode may not remove it. Security and safety departures are
  pinned by definition; a `compat` departure is pinned when the *substitute*
  behavior is what peers expect (the 1002/1009 split) rather than a tolerance.
- `status` — `active` (the code does it) or `pending` (decided, not yet
  implemented, with `notes` saying what is missing).
- `observed` — evidence for a `compat` departure: a test, a trace, a peer and
  version. Compatibility here means **third-party implementations**, never older
  versions of this library, so an unevidenced compat claim is tolerance we would
  like to keep: `needs_observation: true` says that out loud, and the gate
  requires one or the other.
- `rfc` / `impl` — both behaviors stated, because a difference nobody can restate
  cannot be reviewed.

`DIFF:` ids are the strictness axes. `WithStrictness(RFC)` will mean "behave like
M_R" for every unpinned id, and the per-id discriminating traces replay the same
wire under both modes: M_R validates strict mode, M_I validates the default.

**Strict mode is designed, not yet shipped.** No `WithStrictness` option exists
in the library today, so the strictness axes above are a plan, not a mode:
`DIFFERENCES.json` entries speaking present tense ("strict mode refuses it")
describe the behaviour the R1 sweep already measures between M_I and M_R, not
a toggle in the code. If you go looking for the option, it does not exist yet.

## Migration

`ws/testdata/*/NOTES.json` stays the mechanism until the domain it belongs to has
its M_I overlay; entries then move here as attributed differences rather than
accepted warnings. New leniencies go into this table from the start. The
machine-level half of the move is a divergence allowlist
(`ws/testdata/*/DIFFS.json`, generated with the machine's traces): the
DIFFERENCES.json ids that machine's committed traces fire, checked by the
trace replayer against the live connection and by modelgate against this table
(shared vocabulary by import, never by copy).

## The deflate classifier split (done)

`model/gen/deflate.py`'s base dynamics classify with
`deflate_stream.impl_decompress` (the implementation's decompression layer),
so registering the machine with an empty `OVERRIDES` would print `0 differ`
and mean nothing. The split threads `mode` through `deflate.trans`:
`impl` is the machine's own dynamics (the base layer, what the committed
traces replay live), `rfc` is the strict layer on the same states and
alphabet (a non-final compressed fragment must carry a complete DEFLATE
stream; a final frame completes only on the RFC 7692 7.2.1 shape;
size/UTF-8 checks are reachable only on a conforming wire). The rfc
layer reads a state through its accumulated-wire histories
(`ACC_WIRES`, both modes' BFS, rfc reachability iterated to a fixed
point; W8 pins the completion outcome is history-independent, the
pending `d`-progress reads the conservative least-decoded history), and
`divergence_id` attributes every differing cell to a family (W9 pins
the partition: 991 malformed-table, 176 stream-incomplete):

- `DIFF:deflate-malformed-tables` — a wire the RFC 1951 3.2.2/3.2.5/3.2.6
  reference faults (lit-badcode / len-nlen-mismatch / dist-* / btype-reserved)
  that the implementation's decoder accepts and delivers; the strict layer
  faults it (1002).
- `DIFF:deflate-stream-incomplete` — a pending DEFLATE stream (no final
  block) the implementation completes with its completion tail; the strict
  layer faults the incomplete stream (1002).

The cells the strict layer faults and the implementation still completes
are the two families, exactly: `check_r1` requires the computed difference
set to equal the declared one in both directions, and the traces carry
both layers (the top-level block replays live; the `rfcMode` block is
the strict reading of the same cell, verified against the model by
`check_defltraces` and pinned by the sweep — a state the alphabet cannot
reach under the strict dynamics carries no prefix and is pinned by the
sweep, not a live replay).

The stream table and the state machine's witnesses are registered in
the same relation (overlay.py's `_DeflStream` and `_DeflState` cells).
The stream table's cells are the committed exhaustive 1–2 byte domain
(the machine's own maxMessageSize 6): the rfc reading is the
reference classifier (`spec7692`), the impl reading the
implementation's (`impl_decompress`), and the difference is exactly
the lenient acceptances — 5,376 rows (5,126 pending-stream, 198
malformed-table, 51 padding, 1 tail-missing), each attributed by the
spec fault that names its family (check_deflstreamprops I pins the
partition; `divergence_id` in deflate_stream.py is the attribution).
The state machine's cells are its committed witness traces (91
(witness, variant) pairs; both sides of a pair carry identical
expectations, so the server-side id is the cell): a delivery the
strict layer does not classify COMPLETE carries the trace's
divergence field — `DIFF:deflate-odd-shapes`, the entry whose five
shapes (empty, stream-incomplete, tail-shape, padding-nonzero,
lit-badcode) are exactly what the deflstate ledger accepts. The
part-2 byte-granular machine itself (`deflate_state`, Q1–Q4) is the
implementation's streaming model by construction; its spec deltas are
named at that trace level, so it needs no mode split.

Every machine in `model/gen/` now has its overlay registered
(reassembly, close-handshake, RSV1, stream table, state machine),
and both wire layers of the RSV1 machine carry independent nuXmv
encodings (`make defl-gen` cross-checks the strict layer's
reachability claims against the SMV emitted from its dynamics, the
same evidence class the other machines carry). What remains at the
machine level is the declared-but-uncomputable pair:
DIFF:closing-control-writes and DIFF:abrupt-end-1006, whose inputs
(a peer ping during CLOSING; an eof mid-frame) the close and
reassembly alphabets do not yet carry — retiring them is an
abstraction change in `model/gen/` (an RFC-cited axis), after which
their cells exist and the sweep attributes them.
