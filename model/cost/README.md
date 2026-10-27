# model/cost — the containment artifact

What a peer can make this library **spend**: inflate work, allocation against
bytes received, retained scratch, per-connection buffer inventory.

Not an RFC transformation. The RFC machines in `model/gen/` derive their
transitions from RFC text and cite it per transition; this artifact derives its
bounds from a contract the project declares and pins them with deterministic
measurements in Go (counters, never wall-clock). Authority: contract +
measurement. See `doc/MODEL-HYGIENE.md`.

Layout, as it exists today — two files, no generator, no committed traces:

- `LEDGER.json` — the accepted envelopes. Every entry carries a checkable
  envelope (a comparison over named counters, not a `<=` over prose), the
  `measured` values, the `mechanism` in `ws/ws.go` that enforces the bound, and
  the `tests` that measure it. `cmd/modelgate` enforces the schema, requires
  every listed test to exist in `ws/*_test.go`, and rejects vocabulary drift
  (an envelope may not be justified by RFC text; an RFC ledger entry may not be
  justified by cost).
- `README.md` — this file: the envelopes, the candidates, and what each
  candidate lacks.

The witnesses themselves are Go tests (currently `ws/cost_test.go`) because the
quantity being bounded is a property of the implementation's cost, not of a
protocol state machine: the counters are real (`RawConn.inflateProbe.total`),
deterministic, and read through internal-package tests. `make cost` runs exactly
the tests the ledger names.

An optional extension, **not built** and not needed by the gate as it stands:

- `cost.py` — a Python accounting layer charging counters over
  `(declared_len, received, entropy_class, payload_buf, frag_buf, inflate_buf,
  mask_scratch, inflate_work, probe_count, decode_count)` on the
  concretizations the RFC machines already enumerate. It would import those
  machines to learn what is legal and never re-decide a protocol question. Its
  reason to exist is enumeration breadth: the RFC artifacts already carry
  tens of thousands of concrete wires (`ws/testdata/deflstream/oracle.json`,
  `ws/testdata/deflstate/`) that no hand-written Go test sweeps, and charging
  them would find the worst case rather than the one a test happens to pick.
- `check_costprops.py` — the C-series self-checks, including the saturation
  argument for **cost**: a cost counter may saturate only where cost is monotone
  and never discarded, which is *not* the case for the `deflate_state.py`
  outcome saturation (a decoder that errors stops working, so work is
  discarded); importing that argument unchanged would produce a false bound.
- `gen_costwitnesses.py` → `ws/testdata/cost/*.json` — the worst-case wires,
  named in the RFC machines' frame vocabulary (by import, never copied).

Until that layer exists, an envelope whose worst case is only argued and never
swept is a candidate, not an accepted entry — which is why a claim stays outside
the ledger until it names the counter that measures it.

Three envelopes are accepted:

- `ENV:inflate-probe-work` — the final-block boundary search asks the decoder
  whether a candidate prefix ends in a final block, and decoding is the only
  oracle for that question, so the probe's cost is an output-side quantity the
  peer chooses. `probeGuard` stops each probe at `maxMessageSize`;
  `ws/cost_test.go` measures `RawConn.inflateProbe.total` and shows it identical
  (98,304 B at a 64 KiB limit) for wires inflating to 1 MiB, 16 MiB and 64 MiB —
  the work stopped tracking the peer's payload. The acceptance half of the
  witness pins that capping decides nothing: a probe's output is a prefix of the
  message's output, so a message inside the limit never needs a probe past it.
- `ENV:declared-length-alloc` — the payload buffer is sized from the frame's
  *declared* length before a single payload byte arrives, which is what buys one
  allocation per message instead of one per read call. The peer chooses that
  size; `maxMessageSize` is chosen here and is checked before the buffer exists.
  `ws/cost_test.go` reads the frame header and then blocks, recording the largest
  slice the codec was ever asked to fill: 1048576 B for a frame declaring 1 MiB
  with nothing delivered, and **0** for a frame declaring `maxMessageSize+1` —
  the cap runs before the allocation, so the per-connection worst case is exactly
  the limit this side configured. What is accepted is the swap (an up-front
  bounded buffer instead of incremental growth that would allocate repeatedly and
  delay the failure), together with the exposure it leaves: declared length times
  the connections a peer holds open mid-frame, which is bounded by accept rate
  and connection limits the deployment owns.
- `ENV:retained-inflate-scratch` — the decompression buffers are per-connection
  scratch, kept so that steady-state decompression allocates only the payload. Go
  gives capacity back to no one: a connection that carried one 16 MiB message
  would hold a 16 MiB output buffer until it closed, whatever it did afterwards,
  because the buffer is live and merely idle. `releaseScratch` replaces them when
  the message that just completed used less than `cap / scratchRetainFactor`
  (floor `scratchRetainFloor`), so **retention follows the traffic instead of the
  history**: measured 1,049,619 B retained after a 1 MiB message, **1,043 B**
  after one 1024 B message follows (bound 73,728 B). The other witness is the
  necessary half — buffers the traffic still uses are *not* released, which is
  what keeps the one-allocation-per-message steady state intact — and both
  directions carry mutants (`scratch-retain-always`, `scratch-retain-never`).
  The guard is the postcondition, so the envelope holds by construction and the
  witnesses show it firing in both directions; what stays runtime behavior is the
  doubling *inside* `bytes.Buffer` growth, which is why the bound has slack
  instead of equality.

`make cost` runs the tests the ledger names (the pattern comes from
`cmd/modelgate -run-pattern`), and `cmd/modelgate` fails the run if a witness
names a test that does not exist.

## Where the two accepted allocation envelopes came from

Both began as hand-measured findings, and both entered the ledger by having
their *shape* made checkable rather than by re-arguing the trade:

- **Allocation against bytes received** — the motivating figure is still worth
  knowing: 100 stalled connections declaring 16 MiB grew the heap by 1603 MiB
  (~16.03 MiB each), released when the connections closed. `ENV:declared-length-alloc`
  is the shape of it: what the peer picks, what the cap stops, and when.
- **Retained scratch** — the measurement was `cap=16384 KiB` kept by one
  connection after a single 16 MiB compressed message. The runtime's retention
  policy is what made it look un-fixable (see "What stays outside all three" in
  `doc/MODEL-HYGIENE.md`); what was fixable was our own decision to keep the
  buffer forever, which is what `ENV:retained-inflate-scratch` now bounds.

No candidate is currently waiting. A new one needs a deterministic counter in
`ws/cost_test.go` before it can be entered — a heap observation from a benchmark
run is evidence, not an envelope.
