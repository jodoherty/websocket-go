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

R1 is meant to be *computed*: sweep every reachable (state, input) through both
evaluators — `trans(state, frame, mode)` with `mode ∈ {rfc, impl}` — and the
transition either agrees or differs under a `DIFF:` id, in both directions. One
machine with a mode parameter, not two copies: `model/impl/overlay.py` declares
outcome overrides over `model/gen/`, and the difference set is derived rather
than hand-maintained. That sweep is `make impl-model`, **pending**; what
`cmd/modelgate` checks today is the table's integrity (every entry attributed,
evidenced, uniquely named) so the derived set has something honest to match.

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

## Migration

`ws/testdata/*/NOTES.json` stays the mechanism until the domain it belongs to has
its M_I overlay; entries then move here as attributed differences rather than
accepted warnings. New leniencies go into this table from the start.

## Pending: the deflate classifier split

`model/gen/deflate.py` classifies compressed payloads with
`deflate_stream.impl_decompress` (its own words, lines 272-279), so that machine is
written at the *implementation's* decompression layer already. Registering it in
`overlay.MACHINES` with an empty `OVERRIDES` would print `0 differ` and mean
nothing — M_R and M_I would be one machine, because the leniencies are baked into
the base rather than overlaid. So:

1. thread `mode` through `deflate.trans` and the trace generator, with `rfc`
   classifying by `spec7692` (the RFC 7692 7.2.1 shape, already implemented) and
   `impl` by `impl_decompress`;
2. the five `MAY:deflate-accept` shapes and the three `deflstream` leniencies then
   *are* the cells the classifier pair separates, and `ATTRIBUTED["deflate"]`
   becomes checkable in both directions;
3. traces carry both modes (the discriminating-trace requirement), so
   `make deflate-model deflstream deflstate` all re-run against regenerated
   expectations.

Until then `make impl-model` covers `common` only, and the deflate entries in
`DIFFERENCES.json` are declared-and-evidenced but not computed.
