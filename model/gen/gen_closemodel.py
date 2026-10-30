"""Emit the nuXmv (SMV) model of the close-handshake machine.

Derived entirely from the machine's own transitions (closehandshake's
close_trans for the close-body shapes, control_trans for the control/
data input classes, initiate_trans for the initiate input), so the
formal model and the expected-outcome annotations on the traces share
one source of truth.

State variables (VAR):
  state      connection state after the last processed input (OPEN/
             CLOSING/CLOSED, RFC 6455 7.1.1-7.1.4)
  prev_state connection state before the last processed input
  step       peer inputs the model has sent so far (0..BUDGET)

Input variables (IVAR):
  shape      the input the peer sends at the current step: the body
             shape of a Close frame, or the control/data input classes
             (the ping and data frame shapes). Input variables cannot be
             assigned, so `shape` is nondeterministic -- it is the
             peer's free choice, and the model explores every input
             script.
  initiate   whether this endpoint starts the closing handshake at this step
             (RFC 6455 7.1.2: send a Close control frame). This is the one
             transition not driven by a frame arriving: 7.1.3 puts the
             connection in CLOSING on *sending* as well as receiving, so
             without this input CLOSING would be unreachable and the whole
             initiating half of the handshake unmodelled.

The transitions are closehandshake's own: OPEN on a well-formed Close
answers it and closes; OPEN on an invalid Close fails to CLOSED; CLOSING
sends no second frame and closes; CLOSED is absorbing. A peer ping in
any non-closed state owes the pong (5.5.2); a peer data frame in
CLOSING is the 5.5.1 MAY (discard or deliver). Receiving a Close wins
over a simultaneous initiation, which is the both-sides-close-at-once
case of 7.1.5.

For a target transition (FROM, SHAPE) the property
    G !( (prev_state = FROM) & (shape = SHAPE) )
is violated exactly when that transition fires; the counterexample is a minimal
Close script that reaches it. That is the systematic-trace mechanism.
"""

import closehandshake as C

BUDGET = 4
NONE = "NONE"


def emit_model():
    L = []
    a = L.append
    a("MODULE main")
    a("")
    a("VAR")
    a("  state      : { %s };" % ", ".join(C.STATES))
    a("  prev_state : { %s };" % ", ".join(C.STATES))
    a("  step       : 0..%d;" % BUDGET)
    a("")
    a("IVAR")
    a("  shape    : { %s };" % ", ".join(C.FRAME_NAMES + [NONE]))
    a("  initiate : { YES, NO };")
    a("")
    a("ASSIGN")
    a("  init(state)      := %s;" % C.OPEN)
    a("  init(prev_state) := %s;" % C.OPEN)
    a("  init(step)       := 0;")
    a("")
    a("  next(step) := case")
    a("    step < %d : step + 1;" % BUDGET)
    a("    TRUE      : step;")
    a("  esac;")
    a("")
    a("  next(prev_state) := state;")
    a("")
    a("  next(state) := case")
    a("    step >= %d : state;" % BUDGET)
    for s in C.STATES:
        for f in C.FRAME_NAMES:
            # The control/data input classes come from the machine's own
            # dynamics (control_trans), the close shapes from close_trans:
            # one source of truth for the SMV and the traces.
            if f in C.CONTROL_FRAMES:
                to, _o, _rfc = C.control_trans(s, f)
            else:
                to, _o, _rfc = C.close_trans(s, f)
            a("    state=%s & shape=%s : %s;" % (s, f, to))
    # The initiate input (7.1.3): this endpoint's own Close starts the
    # handshake; the transitions come from the machine (initiate_trans),
    # so the SMV and the machine's own reading share one source of
    # truth (the CLOSING/CLOSED no-ops were implicit in the fallthrough
    # before and are made explicit).
    for s in C.STATES:
        to_i, _o, _rfc = C.initiate_trans(s)
        a("    state=%s & initiate=YES : %s;" % (s, to_i))
    a("    TRUE : state;")
    a("  esac;")
    a("")
    return "\n".join(L)


def emit_target_property(from_state, shape):
    """Violated exactly when the transition (from_state, shape) fires."""
    return "LTLSPEC G !( (prev_state = %s) & (shape = %s) );\n" % (from_state, shape)


def emit_properties():
    """Self-consistency properties the model must SATISFY (the proof layer).

    P2: CLOSED is absorbing: once the transport is closed, the state never
    leaves it.
    """
    return "LTLSPEC G ( state = %s -> X( state = %s ) );\n" % (C.CLOSED, C.CLOSED)


if __name__ == "__main__":
    print(emit_model())
    print()
    print(emit_properties())
