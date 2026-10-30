#!/usr/bin/env python3
"""R1: the computed difference between M_R and M_I must be the declared one.

For each machine in the overlay, every (state, frame) cell is evaluated in both
modes (overlay.sweep). The cells that disagree are the differences; this script
requires that set, by id, to equal the set DIFFERENCES.json attributes to that
machine -- in both directions, so an undeclared divergence fails and so does a
declared difference that no cell produces any more.

The attribution lives here (not in DIFFERENCES.json) until the machine an entry
belongs to is a field the table carries; see the note in overlay.py.
"""

import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import overlay  # noqa: E402

# machine -> the DIFF ids that rewrite this machine's steps
ATTRIBUTED = {
    "common": set(),
    # The close-handshake machine: its ledger is empty (zero accepted
    # warnings), so zero difference is the computed claim; its two
    # declared differences (closing-control-writes, abrupt-end-1006)
    # live outside its alphabet and are attributed to the machines
    # that carry those inputs once their alphabets widen.
    "close": set(),
    # The rsv1 machine's two difference families (pinned by W9 in
    # deflate.self_check; the witness cells are the sweep's):
    "deflate": {"DIFF:deflate-malformed-tables", "DIFF:deflate-stream-incomplete"},
    # The stream table's four families (pinned by the I self-check in
    # check_deflstreamprops; the witnesses are the table rows):
    "deflstream": {"DIFF:deflate-malformed-tables", "DIFF:deflate-padding-nonzero",
                   "DIFF:deflate-stream-incomplete", "DIFF:deflate-tail-missing"},
    # The state machine's trace domain: the lenient acceptances its
    # committed witnesses fire (the odd-shapes entry; the five shape
    # names are that entry's observed shapes, pinned by the deflstate
    # ledger and the DIFFS.json allowlist):
    "deflstate": {"DIFF:deflate-odd-shapes"},
}


def main():
    declared = {e["id"]: e for e in json.loads((HERE / "DIFFERENCES.json").read_text())}

    failures = []

    for machine_name in sorted(overlay.MACHINES):
        agreed, differ = overlay.sweep(machine_name)
        computed = set(differ)
        expected = ATTRIBUTED[machine_name]

        for diff_id in sorted(computed - expected):
            failures.append("%s: %s fires but is not attributed to this machine" % (machine_name, diff_id))
        for diff_id in sorted(expected - computed):
            failures.append("%s: %s is declared but no cell produces it" % (machine_name, diff_id))
        for diff_id in sorted(computed):
            if diff_id not in declared:
                failures.append("%s: %s is not in DIFFERENCES.json" % (machine_name, diff_id))

        print("R1 %s: %d cells, %d agree, %d differ (%s)"
              % (machine_name, agreed + sum(len(v) for v in differ.values()), agreed,
                 sum(len(v) for v in differ.values()), ", ".join(sorted(computed)) or "none"))

    if failures:
        for line in failures:
            print("FAIL:", line)
        return 1

    print("r1: the computed M_R/M_I difference equals the declared one")
    return 0


if __name__ == "__main__":
    sys.exit(main())
