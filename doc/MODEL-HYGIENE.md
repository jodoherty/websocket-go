# Model hygiene: four artifacts, four authorities

This library's formal suite used to answer one question. It now has to answer
four, and the answer to each rests on a different kind of evidence. The
distinction is not tidiness: mixed artifacts produce audit answers that
cannot be extracted from a single artifact, and — worse — resource arguments
creeping into specification justifications.

## The artifacts

| artifact | directory | answers | authority | one trace can refute it |
|---|---|---|---|---|
| **RFC-strict model (M_R)** | `model/gen/` | what does RFC 6455 / 7692 / 1951 / 3629 say, read literally? | the RFC text, cited per transition | yes |
| **Implementation model (M_I)** | `model/impl/` | what does this library actually do, and where does it depart from M_R? | M_R plus the attributed differences in `DIFFERENCES.json` | yes |
| **Containment** | `model/cost/` | what can a peer make us spend? | a declared envelope + a deterministic measurement | yes |
| **Termination** | `model/live/` | does it always finish, and given what? | proof under named assumptions | no |

The RFC artifact is the **measure** and is **standalone**: it can be checked,
regenerated, and audited with the other three directories deleted. The
implementation model is the **conformance target** — see *The implementation
model* below.

### Why containment is not part of the RFC artifact

The RFC machines' abstraction is justified by *outcome equivalence*: all wires
in a frame class produce the same protocol outcome, which is what makes the
46-state reassembly machine, the 349-state RSV1 machine, and the exhaustive
DEFLATE table proofs rather than sampling.

Cost needs the dimensions that abstraction discards:

- the **length value**, not just the length form;
- the **entropy** of the payload (the deflate ratio), which no protocol
  machine tracks at all;
- and, for `decompress`, the **algorithm** — the boundary search probes and
  their accumulation — which is an implementation decision with no RFC
  counterpart whatsoever.

Take the product and the state space stops being exhaustive. So the
containment artifact keeps its own axes and asks the RFC machine what is
legal, rather than widening it.

The capping arguments differ too, and this is where a merged model goes wrong.
`deflate_state.py` saturates output at `CAP = MAXMSG + 1` because *"at
`MAXMSG + 1` no further input can change the outcome"*. That is an argument
about **outcome** saturation. A cost counter may only saturate where **cost is
monotone and never discarded** — which fails exactly at the probe path, where
work accumulates past the bound and the output is thrown away. A capped cost
counter written with the outcome argument would report "at cap" and pass over
a live amplification.

### Why termination is not part of either

No finite observation refutes non-termination. A trace can demonstrate that a
run finished; it can never demonstrate that one must. So the termination
artifact has no trace semantics at all: its output is a verdict stated under
an assumption set (`ASSUMPTIONS.json`), and its gate target must not invoke
`go test`. A replay-based "termination test" is the weakest claim in the repo
wearing the strongest costume.

## The rules

Each is enforced by `make model-hygiene` (`cmd/modelgate`); the one exception
is noted.

1. **One-way dependency.** Nothing in `model/gen/` may reference `model/cost/`,
   `model/live/`, or their ledgers. The downstream artifacts may import the
   RFC machines read-only. *Why: two copies of the protocol logic drift, and
   the drift is silent.*
2. **The abstraction-input rule.** A new frame class in an RFC machine needs a
   marker in that file — `# axis <name> — RFC <section>` — and then
   `make model-axes` to re-baseline `model/gen/AXES.json`. "Cost differs
   here" is grounds to add the axis in `model/cost/`, never to widen an RFC
   machine. *Why: the suite's value is that its state spaces are exhaustive; a
   cost-motivated axis converts a proof into bounded model checking without
   anyone deciding that.*
3. **The deletion test.** `make model close-model deflate-model deflstream
   deflstate` must pass with `model/cost/` and `model/live/` removed — the
   behavioural half of rule 1, which `cmd/modelgate` runs for you as
   `make model-deletion`. It copies the RFC artifact's own inputs (the recipes,
   `model/gen/`, `ws/testdata/`) to a scratch tree and *never copies* the two
   downstream artifacts: not copying them is the deletion, so the scratch tree
   cannot fall back on a file the real tree happens to have, and a model that
   had quietly learned to read a cost counter or an assumption id fails naming
   the target. It is opt-in rather than gated because it re-runs five model
   targets (minutes, Python only, no container); `modelgate`'s static check of
   rule 1 stays in `make gate`. Run the deletion test whenever the RFC artifact
   changes in a way that touches shared helpers or data paths.
4. **Every envelope names the test that measures it, and that test must
   exist.** A containment entry carries a `tests` list of `go test` functions;
   `cmd/modelgate` checks each one is still defined in `ws/*_test.go` (the same
   discipline as the MC/DC registry, which refuses a trace pointing at a subtest
   nobody wrote), and `make cost` runs exactly that list. An envelope with no
   test, or whose test has been renamed away, is a bound nothing measures.

5. **Ledgers never cross vocabularies.** An entry in `ws/testdata/*/NOTES.json`
   must cite `RFC <n>` and its id must name the obligation level it diverges
   from (`SHOULD:` / `MAY:`); it may not argue from cost, allocation, speed,
   budgets, benchmarks, throughput, or latency. An entry in
   `model/cost/LEDGER.json` must state a checkable envelope (a comparison) and
   the measurement that pins it, and may not cite the RFC as its
   justification. *Why: "strict here was too expensive" is a resource
   argument wearing a spec citation, and it is how a standalone artifact
   quietly stops being one.*
6. **Shared vocabulary by import, never by copy.** Containment and termination
   witnesses name frame classes defined in the RFC machines. Copied JSON
   vocabularies drift.
7. **The containment gate must be able to fail.** A run in which no witness
   executed fails, as `cmd/mut` fails when every mutant is uncompilable. A
   reporting-only gate rots.
8. **`cmd/mut` and `cmd/mcdc` stay Go-side.** They audit the implementation's
   test suite and cross-check all three artifacts; they belong to none of
   them. Bound comparisons and newly added guards get mutants there, exactly
   as the protocol invariants do.

## Ledgers

`ws/testdata/*/NOTES.json` — accepted **RFC divergences**. Unchanged in
shape; the vocabulary rule is new:

```json
{
  "id": "MAY:deflate-accept:tail-missing",
  "basis": "RFC 7692 7.2.1 (a compliant compressed message ends ...)",
  "reason": "…the RFC permits it; the implementation takes that permission…"
}
```

`ws/testdata/*/DIFFS.json` — accepted **M_R/M_I difference families** (the
machine-level divergence allowlist): the DIFFERENCES.json ids a machine's
committed traces fire, each with a note stating what the family is. The id
vocabulary is imported from the difference table (modelgate fails an id the
table does not carry, an entry with no note, or a duplicate); the machine's
trace replayer fires the ids into the ledger, and the machine's trace
checker or R1 sweep enforces both directions (an observed id with no entry
is an undeclared difference; an entry that fires on no committed trace is
stale). The stream table's partition (no trace files: the committed table
is the domain) is pinned by check_deflstreamprops I instead of a trace
checker.

```json
{
  "id": "DIFF:deflate-stream-incomplete",
  "note": "The rsv1 machine's R1 family: a pending DEFLATE stream …"
}
```

`model/cost/LEDGER.json` — accepted **resource envelopes**. Three are accepted
today (`ENV:inflate-probe-work`, `ENV:declared-length-alloc`,
`ENV:retained-inflate-scratch`); the schema's `tests` list is what makes an
envelope falsifiable:

```json
{
  "id": "ENV:deflate-probe-work",
  "envelope": "inflate_work <= maxMessageSize",
  "measured": "ws: bytes through the flate decoder per message, counted",
  "tests": ["TestProbeInflateWorkIsCappedBySizeLimit"],
  "reason": "a peer buys at most one guarded decode pass per message"
}
```

`model/live/ASSUMPTIONS.json` — named **liveness preconditions** A1–A5: the
peer eventually closes, the transport eventually resolves, `DeadlineStream`
deadlines fire, a `WithDialer` connection is honest about its deadlines, and
net/http bounds request headers ahead of the upgrader. Every termination
verdict prints the set it used: "proved under {A1, A2}".

## Graduation

An artifact joins `make gate` when its first witness or property lands, and,
per rule 6, only if it can fail.

- **`model/cost/` is graduated.** Three envelopes are accepted,
  `ws/cost_test.go` carries the counters they name,
  and `make cost` is in `gate`. The target asks `cmd/modelgate -run-pattern`
  for the test list rather than keeping its own, so the ledger is the single
  source of truth; `cmd/modelgate` fails if a witness names a test that no
  longer exists, because `go test -run` would otherwise match nothing and call
  that a pass. With the ledger emptied the target prints `SKIPPED` — that is
  the zero-envelope state, not a failure.
- **`model/live/` is still a scaffold**: `ASSUMPTIONS.json` carries A1–A5, but
  with no properties written `make live` prints `SKIPPED` and stays out of the
  gate. It must not be wired to `go test` when it lands (rule 5). Until a
  property lands with a verdict, every "reads always terminate" claim rests
  on A1+A2 — the peer eventually closes, and the transport eventually
  resolves — which is exactly why the ledger names them and why the corollary
  is stated in `doc/CONFIDENCE.md`.

## What stays outside all four

Go runtime behaviour: `bytes.Buffer` capacity growth, mallocgc size classes,
GC timing. No model of this shape reaches them, so per-connection retention is
established by deterministic measurement and recorded as a gap between the
containment contract and reality — an honest measurement note, not a proof.

## The implementation model (M_I)

`model/impl/` exists because compatibility, security and safety outrank strict RFC
compliance (`AGENTS.md`), so "conform to the RFC" is the wrong target for code that
deliberately tolerates what a browser sends, or resolves a mid-frame truncation to
1006 for the sake of the application reading it. The split keeps both honest:

- **M_R (`model/gen/`) never changes to match the code.** It is re-read against the
  RFC and nothing else; a compat or safety decision is not an argument that the
  specification means something else.
- **M_I (`model/impl/`) is derived from M_R** — same states, same alphabet, outcome
  overrides declared in one place — and the implementation must match it *exactly*.
  No allowlist, no accepted warnings: zero warnings is the requirement.
- **The two checking relations differ.** R2 (implementation vs M_I) is exact
  conformance. R1 (M_I vs M_R) is a *computed* partition of every reachable
  (state, input) into agree / differ-under-a-declared-id, required to match
  `DIFFERENCES.json` in both directions — an undeclared divergence fails, and so
  does a declared difference the code has outgrown. The sweep is `make
  impl-model`, in the gate: the reassembly machine sweeps at zero difference,
  the RSV1 machine's 1,167 differing cells split into the two declared
  deflate families; the DEFLATE stream machine's overlay is the pending one.
  `cmd/modelgate` validates the table's integrity and the machine-level
  divergence allowlists' vocabulary meanwhile, so the derived set has
  something honest to match.
- **Differences are the strictness axes.** `pinned: false` ids are what
  `WithStrictness(RFC)` will refuse; `pinned: true` marks departures security or
  safety requires in both modes, which is why they are not dials. Per-id
  discriminating traces replay one wire under both modes: M_R validates strict mode,
  M_I validates the default.
- **Attribution is mandatory.** Every entry names its `driver`
  (`compat` | `security` | `safety`) — a departure serving none of the three
  commitments that outrank the RFC has no case to make — and a `compat` driver
  carries `observed:` evidence about a real third-party peer or sets
  `needsObservation: true`. Compatibility means peers that exist, never older
  versions of this library (`doc/COMPATIBILITY.md`).

`ws/testdata/*/NOTES.json` stays the mechanism for domains whose M_I overlay does not
exist yet; those entries migrate into the difference table as their machine gains the
mode parameter, and new leniencies are recorded here from the start. The
machine-level half of the migration is a divergence allowlist
(`ws/testdata/*/DIFFS.json`, generated with the machine's traces): the
DIFFERENCES.json ids that machine's committed traces fire, checked against the
live connection by the trace replayer and against the table by
`cmd/modelgate` — shared vocabulary by import, never by copy.
