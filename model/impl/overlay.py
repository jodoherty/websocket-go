"""The implementation model M_I: M_R (model/gen/) plus the declared differences.

M_R is the RFC read literally and is imported here read-only; this module is the
only place the library's own policy touches the machines. A step is evaluated in
two modes:

    trans(machine, state, frame, mode)   mode in {"rfc", "impl"}

``rfc`` delegates straight to the RFC machine. ``impl`` applies the overrides
declared below, each one keyed to a ``DIFF:`` id in DIFFERENCES.json. Overrides
are *outcome* rewrites over the same states and the same alphabet: an override
that needs a new state or a new frame class is an abstraction change, and those
belong in model/gen/ with an RFC citation (doc/MODEL-HYGIENE.md).

Attribution, and why OVERRIDES is sparse today
----------------------------------------------
The frame-reassembly machine (common.py) has no overrides: every departure in
DIFFERENCES.json lives somewhere else.

  * the DEFLATE acceptance shapes (DIFF:deflate-*) sit in the RSV1
    machine (registered below, its rfc layer is the machine's strict
    reading: the RFC 7692 7.2.1 completion on the shared states and
    alphabet), the stream table (the spec classifier against the
    implementation's decompression loop over the committed exhaustive
    1-2 byte domain, its lenient acceptances attributed by spec fault),
    and the state machine's committed witnesses (the trace-domain
    lenient acceptances, attributed to the odd-shapes entry);
  * DIFF:closing-control-writes and DIFF:abrupt-end-1006 are about inputs the
    close-handshake and reassembly alphabets do not yet carry (a peer ping during
    CLOSING, an eof that lands mid-frame), so they are outside M_R's
    (state, input) grid rather than a rewrite of one of its cells; the close
    machine's registered sweep makes that explicit (its grid carries no such
    cell, so its zero-difference claim is computed, not assumed);
  * the three safety envelopes and DIFF:http10-upgrade are not frame-step
    behavior at all -- they are cost bounds and a handshake rule.

check_r1.py verifies exactly this partition: it sweeps every (state, frame) of a
machine in both modes and requires the computed difference set to equal the ids
attributed to that machine, in both directions. An empty set that really is empty
is a finding worth having -- it is the proof that the reassembly and the
close-handshake machines match the RFC literally.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gen"))

import closehandshake  # noqa: E402  (the close-handshake machine; read-only)
import common  # noqa: E402  (the RFC machine, read-only)
import deflate  # noqa: E402  (the RSV1 machine; its rfc layer is this machine's M_R)
import deflate_stream  # noqa: E402  (the stream classifiers; the table machine's layers)
import gen_deflstatetraces  # noqa: E402  (the state machine's committed witness traces)


class _Rsv1:
    """The rsv1 machine as an overlay machine: its rfc layer (the RFC 7692
    7.2.1 strict completion on the shared states and alphabet) is the
    machine's own strict reading, so "rfc" delegates there rather than to
    a separate gen/ machine. The impl layer (the machine's own dynamics)
    is reached through the OVERRIDES below: each declared difference
    rewrites exactly the cells deflate.divergence_id attributes to it,
    and no other cell is rewritten -- M_I = M_R + the declared set."""

    STATES = deflate.STATES
    FRAMES = deflate.FRAME_NAMES

    def trans(self, state, frame):
        return deflate.trans(state, frame, "rfc")


def _rsv1_difference(diff_id):
    """The rewrite for one declared difference family: the cells the
    machine's attribution names, rewritten to the implementation layer's
    outcome (the machine's own impl dynamics); every other cell is
    untouched (the strict reading stands)."""

    def predicate(state, frame, outcome):
        if deflate.divergence_id(state, frame) == diff_id:
            return deflate.trans(state, frame, "impl")
        return None

    return predicate


class _DeflStream:
    """The DEFLATE stream classifier as an overlay machine: the cells
    are the buffers of the committed exhaustive table (every 1-2 byte
    buffer at the machine's maxMessageSize), not (state, frame) steps.
    The rfc reading is spec7692 (the RFC 7692 7.2.1 classification),
    the impl reading is impl_decompress (the receiver's decompression
    loop). The outcome normalizes to (accepts, payload) so a
    rejection's close code (a concern of the frame machines above)
    never masquerades as a difference: the difference is exactly the
    lenient acceptances, the rows the implementation accepts that the
    strict layer does not classify COMPLETE."""

    MAX_LEN = 2
    MAX_MSG = 6
    FRAMES = ["wire"]

    def __init__(self):
        states = []
        for n in range(1, self.MAX_LEN + 1):
            for v in range(1 << (n * 8)):
                states.append(v.to_bytes(n, "little").hex())
        self.STATES = states

    def trans(self, state, frame):
        _cls, out, _fault = deflate_stream.spec7692(bytes.fromhex(state))
        if _cls == deflate_stream.COMPLETE:
            return (True, out.hex())
        return (False, None)


def _deflstream_difference(diff_id):
    """The rewrite for one declared difference family at the stream
    table: the buffers deflate_stream.divergence_id attributes to it,
    rewritten to the implementation layer's acceptance (the payload it
    decodes); every other buffer is untouched (the strict reading
    stands)."""

    def predicate(state, frame, outcome):
        buf = bytes.fromhex(state)
        if deflate_stream.divergence_id(buf, _DeflStream.MAX_MSG) == diff_id:
            _status, value = deflate_stream.impl_decompress(buf, _DeflStream.MAX_MSG)
            return (True, value.hex())
        return None

    return predicate


_DSTATE_TRACES = None


class _DeflState:
    """The DEFLATE state machine's committed witnesses as overlay cells:
    one cell per (witness, variant) trace pair (the machine's own trace
    domain; both sides of a pair carry identical expectations, so the
    server-side id is the cell). The rfc reading is spec7692 on the
    accumulated wire, the impl reading is the trace's delivery
    expectation (impl_decompress under the machine's maxMessageSize).
    The outcome normalizes to (delivered, payload) so the terminal
    close codes (the 1002 / 1009 / 1007 machine-level terminals, pinned
    by the traces' outcome blocks) never masquerade as differences: the
    difference is exactly the lenient acceptances, the deliveries the
    strict layer does not classify COMPLETE (the odd-shapes entry)."""

    FRAMES = ["wire"]

    def __init__(self):
        traces = _deflstate_traces()
        self.STATES = sorted(tid for tid in traces if tid.endswith("_server"))

    def trans(self, state, frame):
        tr = _deflstate_traces()[state]
        cls, out, _fault = deflate_stream.spec7692(bytes.fromhex(tr["wire"]))
        if cls == deflate_stream.COMPLETE:
            return (True, out.hex())
        return (False, None)


def _deflstate_traces():
    """The committed deflstate witness traces (the machine's own
    generator, run in memory and cached: its Q1 cross-checks execute on
    the way in, so a drift in the generators raises rather than
    silently producing an overlay)."""
    global _DSTATE_TRACES
    if _DSTATE_TRACES is None:
        _DSTATE_TRACES = gen_deflstatetraces.gen()
    return _DSTATE_TRACES


def _deflstate_difference(diff_id):
    """The rewrite for the declared difference family at the state
    machine: the witness cells whose trace carries the attribution
    (delivered although the strict layer does not classify the wire
    COMPLETE), rewritten to the implementation layer's delivery
    outcome; every other cell is untouched (the strict reading
    stands)."""

    def predicate(state, frame, outcome):
        tr = _deflstate_traces()[state]
        if tr.get("divergence", {}).get("id") != diff_id:
            return None
        payload = next((e["payload"] for e in tr["events"]
                        if e["kind"] == "msg"), None)
        if payload is None:
            raise AssertionError(
                "cell %s attributed to %s but delivers no message"
                % (state, diff_id))
        return (True, payload)

    return predicate


class _Close:
    """The close-handshake machine as an overlay machine: its cells are
    the (state, input) grid over the RFC's own three states and its
    full alphabet -- the 17 close-body shapes, the control/data input
    classes (the closing-handshake window: a peer ping owes the pong
    even in CLOSING, 5.5.2; a peer data frame there is the 5.5.1 MAY),
    and the initiate input (this endpoint's own Close, 7.1.3). The
    machine is a literal RFC transformation (P1-P8, the nuXmv
    cross-check), so its rfc reading is the machine itself and the impl
    reading applies only the declared overrides -- which are empty: the
    control/data cells' implementation behavior (the pong answered, the
    data processed-or-dropped per face, the peer's close code surviving)
    sits inside the RFC's own MUST/MAY outcomes, so the layers agree
    and zero-difference is the computed claim. The declared
    DIFF:closing-control-writes entry documents the Go-surface mapping
    (the writable set, the session's discard policy) that those cells
    pin; its cells exist in this sweep now (the model-side gap is
    retired, not the difference). The other declared close difference
    (DIFF:abrupt-end-1006) lives in the reassembly machine's alphabet
    (the eof concretizations), not here."""

    STATES = closehandshake.STATES
    FRAMES = closehandshake.FRAME_NAMES + ["initiate"]

    def trans(self, state, frame):
        if frame == "initiate":
            return closehandshake.initiate_trans(state)
        if frame in closehandshake.CONTROL_FRAMES:
            return closehandshake.control_trans(state, frame)
        return closehandshake.close_trans(state, frame)


MACHINES = {"common": common, "deflate": _Rsv1(), "deflstream": _DeflStream(),
            "deflstate": _DeflState(), "close": _Close()}

# machine -> {DIFF id: predicate over (state, frame, outcome) -> rewritten outcome}
#
# A predicate is evaluated on the RFC machine's own result
# (to_state, emits, rfc, fault); the rewrite returns the outcome M_I says this
# library produces. Populating this table is what migrating a NOTES.json entry
# means in practice.
OVERRIDES = {
    "deflate": {
        "DIFF:deflate-malformed-tables": _rsv1_difference("DIFF:deflate-malformed-tables"),
        "DIFF:deflate-stream-incomplete": _rsv1_difference("DIFF:deflate-stream-incomplete"),
    },
    "deflstream": {
        "DIFF:deflate-malformed-tables": _deflstream_difference("DIFF:deflate-malformed-tables"),
        "DIFF:deflate-padding-nonzero": _deflstream_difference("DIFF:deflate-padding-nonzero"),
        "DIFF:deflate-stream-incomplete": _deflstream_difference("DIFF:deflate-stream-incomplete"),
        "DIFF:deflate-tail-missing": _deflstream_difference("DIFF:deflate-tail-missing"),
    },
    "deflstate": {
        "DIFF:deflate-odd-shapes": _deflstate_difference("DIFF:deflate-odd-shapes"),
    },
}


def trans(machine_name, state, frame, mode):
    """One frame step under ``mode``: "rfc" (M_R) or "impl" (M_I)."""
    machine = MACHINES[machine_name]
    outcome = machine.trans(state, frame)

    if mode == "rfc":
        return outcome
    if mode != "impl":
        raise ValueError("unknown mode %r" % (mode,))

    for _diff_id, predicate in OVERRIDES.get(machine_name, {}).items():
        rewritten = predicate(state, frame, outcome)
        if rewritten is not None:
            return rewritten

    return outcome


def sweep(machine_name):
    """Partition every (state, frame) of a machine into agree / differ.

    Returns (agree_count, {diff_id: [witness (state, frame) ...]}). The ids come
    from OVERRIDES: a cell whose outcome is rewritten is a difference, and a cell
    that fires no predicate is agreement with the RFC.
    """
    machine = MACHINES[machine_name]
    agreed = 0
    differ = {}

    for state in machine.STATES:
        for frame in machine.FRAMES:
            strict = trans(machine_name, state, frame, "rfc")
            policy = trans(machine_name, state, frame, "impl")
            if strict == policy:
                agreed += 1
                continue

            for diff_id, predicate in OVERRIDES.get(machine_name, {}).items():
                if predicate(state, frame, strict) is not None:
                    differ.setdefault(diff_id, []).append((state, frame))
                    break

    return agreed, differ
