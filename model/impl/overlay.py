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

  * the DEFLATE acceptance shapes (DIFF:deflate-*) sit in the RSV1 machine
    (registered below, its rfc layer is the machine's strict reading: the
    RFC 7692 7.2.1 completion on the shared states and alphabet) and the
    stream machine, whose overlay lands next;
  * DIFF:closing-control-writes and DIFF:abrupt-end-1006 are about inputs the
    close-handshake and reassembly alphabets do not yet carry (a peer ping during
    CLOSING, an eof that lands mid-frame), so they are outside M_R's
    (state, input) grid rather than a rewrite of one of its cells;
  * the three safety envelopes and DIFF:http10-upgrade are not frame-step
    behavior at all -- they are cost bounds and a handshake rule.

check_r1.py verifies exactly this partition: it sweeps every (state, frame) of a
machine in both modes and requires the computed difference set to equal the ids
attributed to that machine, in both directions. An empty set that really is empty
is a finding worth having -- it is the proof that the reassembly machine matches
the RFC literally.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gen"))

import common  # noqa: E402  (the RFC machine, read-only)
import deflate  # noqa: E402  (the RSV1 machine; its rfc layer is this machine's M_R)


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


MACHINES = {"common": common, "deflate": _Rsv1()}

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
