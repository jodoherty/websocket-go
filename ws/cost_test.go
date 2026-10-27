package ws

import (
	"bytes"
	"compress/flate"
	"errors"
	"testing"
)

// Containment evidence: the deterministic counters behind the envelopes in
// model/cost/LEDGER.json. These are not timing tests and not benchmarks — a
// resource bound is only a gate if a run measures the thing the envelope names,
// in units, and fails when the envelope is crossed. doc/MODEL-HYGIENE.md.

// zerosStream returns a complete DEFLATE stream (it ends in a BFINAL block) that
// inflates to exactly n bytes of zero. Zeros compress by roughly three orders of
// magnitude, so a few kilobytes of wire stand for a payload orders of magnitude
// larger — exactly the shape a peer buys work with.
func zerosStream(tb testing.TB, n int) []byte {
	tb.Helper()

	var out bytes.Buffer

	w, err := flate.NewWriter(&out, flate.BestCompression)
	if err != nil {
		tb.Fatalf("flate.NewWriter: %v", err)
	}

	filler := make([]byte, 1<<16)
	for written := 0; written < n; {
		chunk := min(n-written, len(filler))
		n2, writeErr := w.Write(filler[:chunk])
		if writeErr != nil {
			tb.Fatalf("flate write: %v", writeErr)
		}

		written += n2
	}

	closeErr := w.Close()
	if closeErr != nil {
		tb.Fatalf("flate close: %v", closeErr)
	}

	return out.Bytes()
}

// compressedConn is a RawConn with permessage-deflate negotiated and
// maxMessageSize set to limit, over an in-memory transport. decompress is
// driven directly: the counter these tests read is per-connection, and driving
// one call isolates one message's cost.
func compressedConn(limit int) *RawConn {
	fake := &fakeConn{}
	raw := newRawConn(fake, fake, true, int64(limit), 0, 0)
	raw.fc.deflate = true

	return raw
}

// probeBudget is the containment contract for the final-block boundary search:
// the whole segment is probed once, the search adds at most one probe per halving
// of the remaining byte range, and probeGuard stops each probe at the size limit.
// The payload's inflated size does not appear anywhere in this expression — that
// is what the cap buys. The slack is the guard's own granularity: it counts the
// copy chunk that crosses the cap, and copy chunks are inflateCopyScratch.
func probeBudget(compressed, limit int) int64 {
	probes := 1
	for remaining := compressed; remaining > 1; remaining >>= 1 {
		probes++
	}

	return int64(probes) * int64(limit+inflateCopyScratch)
}

// TestProbeInflateWorkIsCappedBySizeLimit pins the envelope
// `probe_inflate_bytes <= probes(maxMessageSize-accepting) * maxMessageSize`:
// a peer that sends a small, high-ratio complete stream cannot make this side
// inflate more than the size bound per probe, however large the stream inflates
// to. Before the cap the probe decoded the payload in full once per probe, so
// the work tracked the peer's chosen inflated size and the bound was consulted
// only at the end.
func TestProbeInflateWorkIsCappedBySizeLimit(t *testing.T) {
	t.Parallel()
	const limit = 64 << 10

	cases := []struct {
		name     string
		inflated int
	}{
		{"16x-the-limit", 1 << 20},
		{"256x-the-limit", 16 << 20},
		{"1024x-the-limit", 64 << 20},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			wire := zerosStream(t, tc.inflated)
			raw := compressedConn(limit)

			before := raw.inflateProbe.total

			_, err := raw.decompress(wire)

			work := raw.inflateProbe.total - before
			if !errors.Is(err, errMessageTooBig) {
				t.Fatalf("decompress(%d MiB inflated) err = %v, want errMessageTooBig",
					tc.inflated>>20, err)
			}

			budget := probeBudget(len(wire), limit)
			if work > budget {
				t.Fatalf("probe inflated %d bytes for a %d byte wire at limit %d, over the %d byte "+
					"budget: the boundary probe must stop at the size bound, not at the payload's end",
					work, len(wire), limit, budget)
			}
			t.Logf("wire %d B, inflated %d MiB, probe work %d B, budget %d B",
				len(wire), tc.inflated>>20, work, budget)
		})
	}
}

// TestProbeCapRejectsOnlyPastTheLimit is the other half of the envelope: the cap
// refuses nothing the size bound would have accepted — a message that inflates
// within maxMessageSize still decodes, whole, including the multi-stream wire the
// boundary search exists for.
func TestProbeCapRejectsOnlyPastTheLimit(t *testing.T) {
	t.Parallel()
	const limit = 64 << 10

	t.Run("single-stream", func(t *testing.T) {
		t.Parallel()
		wire := zerosStream(t, 32<<10)
		raw := compressedConn(limit)

		payload, err := raw.decompress(wire)
		if err != nil {
			t.Fatalf("decompress(32 KiB inflated, limit 64 KiB) = %v", err)
		}

		if len(payload) != 32<<10 {
			t.Fatalf("payload = %d bytes, want %d", len(payload), 32<<10)
		}
		if work := raw.inflateProbe.total; work > probeBudget(len(wire), limit) {
			t.Fatalf("probe work %d B over budget %d B", work, probeBudget(len(wire), limit))
		}
	})

	t.Run("two-streams", func(t *testing.T) {
		t.Parallel()
		// Two complete streams concatenated: decompress must find the boundary
		// between them (the search the probe exists to serve) and concatenate
		// both halves, even though the second stream's dictionary continues
		// from the first.
		first := zerosStream(t, 20<<10)
		second := zerosStream(t, 20<<10)
		wire := append(append([]byte{}, first...), second...)
		raw := compressedConn(limit)

		payload, err := raw.decompress(wire)
		if err != nil {
			t.Fatalf("decompress(two streams) = %v", err)
		}

		if len(payload) != 40<<10 {
			t.Fatalf("payload = %d bytes, want the two streams concatenated (%d)", len(payload), 40<<10)
		}
	})

	t.Run("over-the-limit-exactly", func(t *testing.T) {
		t.Parallel()
		// One byte past the bound: rejected, and the probe work still capped.
		wire := zerosStream(t, limit+1)
		raw := compressedConn(limit)

		before := raw.inflateProbe.total

		_, err := raw.decompress(wire)

		work := raw.inflateProbe.total - before
		if !errors.Is(err, errMessageTooBig) {
			t.Fatalf("decompress(limit+1) err = %v, want errMessageTooBig", err)
		}
		if work > probeBudget(len(wire), limit) {
			t.Fatalf("probe work %d B over budget %d B", work, probeBudget(len(wire), limit))
		}
	})
}
