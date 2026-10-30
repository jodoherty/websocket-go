"""Close-handshake trace <-> model consistency check, pure Python.

Run by `make close-model`. Verifies that every committed trace in
ws/testdata/closehandshake/ is a faithful artifact of the model:

  * each frame's concrete bytes match the model's encoding for exactly one
    input shape on that side (no hand-edited or stale bytes);
  * the recorded state/shape/initCode match a defined transition (the
    control/data cells: one input frame, or the input plus the peer's
    Close in CLOSING);
  * replaying the (state, input) through closehandshake reproduces the
    recorded expected outcomes, resolution, and disposition.

This catches hand-edited traces and model drift (closehandshake.py changed
without a regeneration). It needs no container -- only the model and the
traces.
"""

import json
import os
import sys

import closehandshake as C


# The close shape the CLOSING control cells end on (distinct from the
# initiation's code, so the resolution proves the peer's code survived).
CLOSING_TAIL_SHAPE = "close1001"


def input_lookup(side):
    """Map concrete bytes (hex) -> input shape (close body shape or
    control/data class), for one side."""
    m = {}
    for f in C.CLOSE_FRAMES:
        m[C.encode_close(f, side).hex()] = f
    for f in C.CONTROL_FRAMES:
        m[C.encode_input(f, side).hex()] = f
    return m


def check_trace(tr):
    """Replay a trace through the model; return (ok, message)."""
    side = tr["side"]
    state = tr["state"]
    if state not in C.STATES:
        return False, "state %r not a model state" % state
    lookup = input_lookup(side)
    frames = tr["frames"]
    is_control = tr["shape"] in C.CONTROL_FRAMES
    # The control cells: one input frame (OPEN/CLOSED) or the input plus
    # the peer's Close (CLOSING). The close-shape cells: exactly one.
    if is_control:
        want = 2 if state == C.CLOSING else 1
        if len(frames) != want:
            return False, "control cell %s: want %d frames, got %d" % (tr["shape"], want, len(frames))
        if state == C.CLOSING:
            if frames[1] not in lookup or lookup[frames[1]] != CLOSING_TAIL_SHAPE:
                return False, "CLOSING control cell must end on %s" % CLOSING_TAIL_SHAPE
    else:
        if len(frames) != 1:
            return False, "want exactly 1 frame, got %d" % len(frames)
    h = frames[0]
    if h not in lookup:
        return False, "frame %x not a model input on %s" % (int(h, 16), side)
    shape = lookup[h]
    if shape != tr["shape"]:
        return False, "frame decodes to %s, trace says %s" % (shape, tr["shape"])
    # initCode is set exactly for CLOSING/CLOSED.
    if (tr["initCode"] is None) != (state == C.OPEN):
        return False, "initCode presence does not match state %s" % state

    if is_control:
        _to, outs, _rfc = C.control_trans(state, shape)
        if state == C.CLOSING:
            resolution = C.resolution(C.CLOSING, CLOSING_TAIL_SHAPE)
        else:
            resolution = 0
        if tr["resolution"] != resolution:
            return False, "resolution %r != model %r" % (tr["resolution"], resolution)
        if tr["disposition"] != "clean":
            return False, "disposition %r != model 'clean'" % tr["disposition"]
        if tr["outcomes"] != outs:
            return False, "outcomes %r != model %r" % (tr["outcomes"], outs)
        return True, ""

    a = C.close_assertions(state, shape)
    if tr["resolution"] != a["resolution"]:
        return False, "resolution %r != model %r" % (tr["resolution"], a["resolution"])
    if tr["disposition"] != a["disposition"]:
        return False, "disposition %r != model %r" % (tr["disposition"], a["disposition"])
    if tr["outcomes"] != a["outcomes"]:
        return False, "outcomes %r != model %r" % (tr["outcomes"], a["outcomes"])
    return True, ""


def main():
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    trace_dir = os.path.join(root, "ws", "testdata", "closehandshake")
    if not os.path.isdir(trace_dir):
        sys.exit("trace dir %s not found" % trace_dir)

    failures = []
    count = 0
    for name in sorted(os.listdir(trace_dir)):
        if not name.endswith(".json") or name == "NOTES.json":
            continue
        count += 1
        with open(os.path.join(trace_dir, name)) as fh:
            tr = json.load(fh)
        ok, msg = check_trace(tr)
        if not ok:
            failures.append("%s: %s" % (tr["id"], msg))

    if failures:
        for line in failures:
            print("FAIL", line, file=sys.stderr)
        sys.exit("close trace check failed (%d of %d)" % (len(failures), count))
    print("close trace check: %d traces consistent with the model" % count)


if __name__ == "__main__":
    main()
