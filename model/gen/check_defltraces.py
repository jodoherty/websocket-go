"""Trace <-> model consistency check for the RSV1 / compressed-message
machine, pure Python.

Run by `make deflate-model`. Verifies that every committed trace in
ws/testdata/deflate/ is a faithful artifact of the model:

  * each frame's concrete bytes match the model's encoding for exactly one
    frame class on that side (no hand-edited or stale bytes; W5 in
    deflate.self_check guarantees the lookup is unambiguous);
  * replaying the frame classes through deflate.trans reproduces the
    recorded expected ReadEvent results (the delivered payload is the
    decompressed concatenation for compressed messages);
  * the recorded terminal outcomes match the model's;
  * the rfcMode block (the strict layer's reading of the cell) is the
    model's: its prefix reaches fromState under the strict dynamics, its
    expectations are trace_assertions in rfc mode, and a state it cannot
    reach carries no prefix;
  * the divergence field is the model's divergence_id for the cell (named
    exactly when the layers differ), and DIFFS.json lists exactly the
    divergence ids the committed traces fire (a declared entry that no
    trace fires is stale; an observed id with no entry is an undeclared
    difference).

This catches hand-edited traces and model drift (deflate.py changed
without a regeneration). It needs no container -- only the model and the
traces.
"""

import json
import os
import sys
from collections import deque

import deflate as D


def frame_lookup(side):
    """Map concrete bytes (hex) -> frame class name, for one side.
    W5 (deflate.self_check) guarantees no two classes collide, so the
    lookup is unambiguous."""
    m = {}
    for f in D.FRAME_NAMES:
        m[D.encode(f, side).hex()] = f
    return m


def frame_classes(side, hexes):
    """Concrete hex frames -> frame class names; None when any hex is not
    a model frame on that side."""
    lookup = frame_lookup(side)
    out = []
    for h in hexes:
        if h not in lookup:
            return None
        out.append(lookup[h])
    return out


def reachable_under(mode, state):
    """Whether `state` is reachable from IDLE under `mode` dynamics."""
    if state == D.IDLE:
        return True
    parent = {D.IDLE: None}
    q = deque([D.IDLE])
    while q:
        s = q.popleft()
        if s == state:
            return True
        for f in D.FRAME_NAMES:
            to = D.trans(s, f, mode)[0]
            if to == D.TERM or to in parent:
                continue
            parent[to] = (s, f)
            q.append(to)
    return False


def check_trace(tr):
    """Replay a trace through the model; return (ok, message)."""
    side = tr["side"]
    frames = frame_classes(side, tr["frames"])
    if frames is None:
        return False, "a frame is not a model frame on %s" % side
    a = D.trace_assertions(frames)
    if a["events"] != tr.get("events"):
        return False, "events %r != recorded %r" % (a["events"], tr.get("events"))
    if a["terminal"] != tr.get("terminal"):
        return False, "terminal %r != recorded %r" % (a["terminal"], tr.get("terminal"))

    # The strict layer's block: the rfc prefix must reach fromState under
    # the strict dynamics (or the state is unreachable there and carries
    # no prefix), and the recorded expectations must be the model's rfc
    # expectations for that prefix.
    rfc_mode = tr.get("rfcMode")
    from_state = tr["fromState"]
    if rfc_mode is None:
        return False, "no rfcMode block"
    if not rfc_mode.get("reachable"):
        if "frames" in rfc_mode:
            return False, "unreachable rfcMode block carries frames"
        if reachable_under("rfc", from_state):
            return False, "rfcMode unreachable but %s is reachable under the strict dynamics" % from_state
    else:
        rfc_frames = frame_classes(side, rfc_mode.get("frames", []))
        if rfc_frames is None or not rfc_frames:
            return False, "rfcMode frames are not model frames"
        state = D.IDLE
        for f in rfc_frames[:-1]:
            state = D.trans(state, f, "rfc")[0]
            if state == D.TERM:
                return False, "rfcMode prefix goes terminal before the final frame"
        if state != from_state:
            return False, "rfcMode prefix ends at %s, want %s" % (state, from_state)
        ar = D.trace_assertions(rfc_frames, "rfc")
        if ar["events"] != rfc_mode.get("events"):
            return False, "rfcMode events %r != recorded %r" % (ar["events"], rfc_mode.get("events"))
        if ar["terminal"] != rfc_mode.get("terminal"):
            return False, "rfcMode terminal %r != recorded %r" % (ar["terminal"], rfc_mode.get("terminal"))

    # The divergence field is the model's attribution for the cell.
    want = D.divergence_id(from_state, tr["frame"])
    got = tr.get("divergence", {}).get("id") if tr.get("divergence") else None
    if want != got:
        return False, "divergence %r != model's %r" % (got, want)
    return True, ""


def main():
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    trace_dir = os.path.join(root, "ws", "testdata", "deflate")
    if not os.path.isdir(trace_dir):
        sys.exit("trace dir %s not found" % trace_dir)

    failures = []
    count = 0
    fired = set()
    for name in sorted(os.listdir(trace_dir)):
        if not name.endswith(".json") or name in ("NOTES.json", "DIFFS.json"):
            continue
        count += 1
        with open(os.path.join(trace_dir, name)) as fh:
            tr = json.load(fh)
        if tr.get("divergence"):
            fired.add(tr["divergence"]["id"])
        ok, msg = check_trace(tr)
        if not ok:
            failures.append("%s: %s" % (tr["id"], msg))

    # DIFFS.json: exactly the divergence ids the committed traces fire.
    diffs_path = os.path.join(trace_dir, "DIFFS.json")
    with open(diffs_path) as fh:
        listed = {e["id"] for e in json.load(fh)}
    if fired - listed:
        failures.append("DIFFS.json lacks the fired id(s) %r" % sorted(fired - listed))
    if listed - fired:
        failures.append("DIFFS.json entry(s) %r fire on no committed trace (stale)" % sorted(listed - fired))

    if failures:
        for line in failures:
            print("FAIL", line, file=sys.stderr)
        sys.exit("deflate trace check failed (%d of %d)" % (len(failures), count))
    print("deflate trace check: %d traces consistent with the model (%d divergence cells, %d entries)" % (count, len(fired), len(listed)))


if __name__ == "__main__":
    main()
