package ws

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"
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

// stalledPayload serves a fixed prefix — a complete frame header — and then
// blocks, recording the largest slice it was ever asked to fill. That record is
// the containment witness for the payload buffer: a decoder that asks for
// declared_len bytes before a single payload byte arrives holds declared_len per
// stalled frame, which is the quantity the peer chooses.
type stalledPayload struct {
	prefix  []byte
	handed  atomic.Int64
	release chan struct{}
}

func (r *stalledPayload) Read(p []byte) (int, error) {
	if len(r.prefix) > 0 {
		n := copy(p, r.prefix)
		r.prefix = r.prefix[n:]

		return n, nil
	}

	for {
		seen := r.handed.Load()
		if int64(len(p)) <= seen || r.handed.CompareAndSwap(seen, int64(len(p))) {
			break
		}
	}

	<-r.release

	return 0, io.EOF
}

// headerDeclaring is the header of an unmasked binary frame declaring size
// bytes. The codec here is the client side, which reads unmasked server frames,
// so the header is the whole prefix before the payload.
func headerDeclaring(size uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte{
		0x82, 0x7f, // FIN + binary, mask bit clear (server-to-client), 64-bit length
	}, size)
}

// TestPayloadBufferIsTheDeclaredLengthBeforeAnyByteArrives pins the first half
// of the ENV:declared-length-alloc envelope: the payload buffer is exactly what
// the frame declared, and it exists before any of the payload has arrived. That
// up-front sizing is what buys one allocation per message — the cost is that the
// peer, not this library, picks the size of the buffer.
func TestPayloadBufferIsTheDeclaredLengthBeforeAnyByteArrives(t *testing.T) {
	t.Parallel()

	const declared = 1 << 20

	stall := &stalledPayload{prefix: headerDeclaring(declared), release: make(chan struct{})}
	raw := newRawConn(&fakeConn{}, stall, true, declared*4, 0, 0)

	done := make(chan error, 1)

	go func() {
		_, err := raw.fc.readFrame()
		done <- err
	}()

	handed, waited := int64(0), time.Now().Add(2*time.Second)
	for time.Now().Before(waited) {
		if handed = stall.handed.Load(); handed > 0 {
			break
		}

		time.Sleep(time.Millisecond)
	}

	if handed != declared {
		t.Fatalf("codec asked to fill %d bytes for a frame declaring %d (0 means it never asked)",
			handed, declared)
	}

	close(stall.release)

	// Releasing the stall ends the transport with nothing delivered, so the frame
	// fails as a truncated read: the buffer was allocated, the payload never came.
	frameErr := <-done
	if !errors.Is(frameErr, io.EOF) {
		t.Fatalf("readFrame after releasing the stalled payload: err = %v, want a read EOF", frameErr)
	}
}

// TestOverLimitDeclarationAllocatesNoPayloadBuffer pins the second half of
// ENV:declared-length-alloc: the size check runs before the buffer exists, so a
// declaration past maxMessageSize is rejected without materializing anything.
// The exposure is therefore capped per connection at the limit this side
// configured, however large the peer's declarations get.
func TestOverLimitDeclarationAllocatesNoPayloadBuffer(t *testing.T) {
	t.Parallel()

	const limit = 1 << 20

	stall := &stalledPayload{prefix: headerDeclaring(limit + 1), release: make(chan struct{})}
	defer close(stall.release)

	raw := newRawConn(&fakeConn{}, stall, true, limit, 0, 0)

	_, readErr := raw.fc.readFrame()
	if !errors.Is(readErr, errProtocol) {
		t.Fatalf("readFrame(declared %d, limit %d) err = %v, want errProtocol",
			limit+1, limit, readErr)
	}

	if handed := stall.handed.Load(); handed != 0 {
		t.Fatalf("the size check let the codec ask for a %d byte payload buffer", handed)
	}
}

// retainedScratch is what a connection keeps for decompression after a message
// completes: the output buffer's capacity plus the wire staging buffer's. Both
// are per-connection and both grow by Go's capacity retention, so without a
// policy they remember the largest message the connection ever carried.
func retainedScratch(raw *RawConn) int {
	return raw.inflateBuf.Cap() + cap(raw.inflateWire)
}

// TestInflateScratchTracksRecentUseNotHistory pins ENV:retained-inflate-scratch:
// retention may follow what the traffic uses, never what the history peaked at.
// The bound is the one releaseScratch enforces — recent use times the allowed
// slack, plus the floor below which holding capacity is not worth counting.
func TestInflateScratchTracksRecentUseNotHistory(t *testing.T) {
	t.Parallel()

	const (
		limit = 1 << 20
		small = 1024
	)

	raw := compressedConn(limit)

	_, decErr := raw.decompress(zerosStream(t, limit))
	if decErr != nil {
		t.Fatalf("decompress(1 MiB): %v", decErr)
	}

	peak := retainedScratch(raw)
	if peak < limit/2 {
		t.Fatalf("retained %d B after a %d B message: the buffer never grew to serve it", peak, limit)
	}

	// Traffic settles far below the peak. The envelope is about the *last*
	// message, so the peak is allowed to be held for one more message and no
	// further.
	_, smallErr := raw.decompress(zerosStream(t, small))
	if smallErr != nil {
		t.Fatalf("decompress(small): %v", smallErr)
	}

	settled := retainedScratch(raw)
	bound := small*scratchRetainFactor + scratchRetainFloor
	if settled > bound {
		t.Fatalf("retained %d B after small traffic (peak was %d B), envelope %d B", settled, peak, bound)
	}

	if settled >= peak {
		t.Fatalf("retention did not follow the traffic down: %d B held, peak %d B", settled, peak)
	}

	t.Logf("retained scratch: peak %d B -> %d B after %d B messages (bound %d B)",
		peak, settled, small, bound)
}

// TestReleaseScratchKeepsProportionalBuffers covers the other side of both
// guards: buffers that the traffic actually uses are kept, which is what leaves
// the steady state at one allocation per message. Without this half the shrink
// could as well be "release every message" and the compressed allocation budget
// would pay for it.
func TestReleaseScratchKeepsProportionalBuffers(t *testing.T) {
	t.Parallel()

	const used = 1 << 20

	raw := compressedConn(used)
	_, warmErr := raw.decompress(zerosStream(t, 64))
	if warmErr != nil {
		t.Fatalf("decompress(warm-up): %v", warmErr)
	}

	raw.inflateBuf.Write(make([]byte, used))
	raw.inflateWire = make([]byte, used)

	raw.releaseScratch(used, used)

	if raw.inflateBuf.Cap() < used {
		t.Fatalf("output buffer released under proportional traffic: cap %d B, used %d B",
			raw.inflateBuf.Cap(), used)
	}

	if cap(raw.inflateWire) != used {
		t.Fatalf("wire buffer released under proportional traffic: cap %d B, used %d B",
			cap(raw.inflateWire), used)
	}

	// Same buffers, traffic that collapses: both are now past the slack.
	raw.releaseScratch(64, 64)

	if raw.inflateBuf.Cap() != 0 || cap(raw.inflateWire) != 0 {
		t.Fatalf("stale buffers kept: out %d B, wire %d B", raw.inflateBuf.Cap(), cap(raw.inflateWire))
	}
}

// TestProbeLifetimeBudgetEnforced pins ENV:inflate-probe-lifetime: a
// connection pre-loaded to the lifetime budget is refused before the
// boundary search runs — the fallback is the connection failing, never a
// silently truncated payload. The counter is cumulative over the
// connection's life (the point of the lifetime envelope).
func TestProbeLifetimeBudgetEnforced(t *testing.T) {
	t.Parallel()
	const limit = 64 << 10

	// A single-stream wire still forces the final-block boundary search,
	// the one place probe work scales with the search rather than the shape.
	wire := zerosStream(t, 20<<10)

	raw := compressedConn(limit)
	raw.inflateProbe.total = probeLifetimeBudget(int64(limit))

	_, err := raw.decompress(wire)
	if err == nil {
		t.Fatal("decompress at the lifetime budget = nil, want the budget failure")
	}
	if !errors.Is(err, errProbeBudgetExhausted) {
		t.Fatalf("decompress at the budget = %v, want errProbeBudgetExhausted", err)
	}
	if !errors.Is(err, errProtocol) {
		t.Fatalf("decompress at the budget = %v, want the protocol-violation wrapper (1002)", err)
	}
}

// TestProbeLifetimeBudgetBoundary pins the other half: a connection with
// just under the budget still delivers its search-heavy message, and the
// next message on the same connection fails at the budget.
func TestProbeLifetimeBudgetBoundary(t *testing.T) {
	t.Parallel()
	const limit = 64 << 10

	wire := zerosStream(t, 20<<10)

	raw := compressedConn(limit)
	raw.inflateProbe.total = probeLifetimeBudget(int64(limit)) - 1

	payload, err := raw.decompress(wire)
	if err != nil {
		t.Fatalf("decompress just under the budget = %v, want the delivery", err)
	}
	if len(payload) != 20<<10 {
		t.Fatalf("payload = %d bytes, want 20 KiB", len(payload))
	}

	// The spent work pushes the counter past the budget: the next message
	// on the same connection is refused at the budget.
	_, err = raw.decompress(wire)
	if err == nil {
		t.Fatal("second decompress on the same connection = nil, want the budget failure")
	}
	if !errors.Is(err, errProbeBudgetExhausted) {
		t.Fatalf("second decompress = %v, want errProbeBudgetExhausted", err)
	}
}
