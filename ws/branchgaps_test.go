package ws

// This file closes the branch-coverage gaps reported by
// cmd/branchcov: the error outcomes that the main suites exercise only
// from one direction (missing header vs. wrong header, oversized read vs.
// oversized write, first fragment vs. fragment chain, ...).

import (
	"bufio"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// failWriteConn is a net.Conn whose Write always fails. It exists to reach
// the write-failure branches that a healthy transport cannot produce.
type failWriteConn struct{}

func (failWriteConn) Read(_ []byte) (int, error)  { return 0, io.EOF }
func (failWriteConn) Write(_ []byte) (int, error) { return 0, errors.New("simulated write failure") }
func (failWriteConn) SetReadDeadline(time.Time) error {
	return nil
}
func (failWriteConn) SetWriteDeadline(time.Time) error { return nil }
func (failWriteConn) SetDeadline(time.Time) error      { return nil }
func (failWriteConn) LocalAddr() net.Addr              { return fakeAddr{} }
func (failWriteConn) RemoteAddr() net.Addr             { return fakeAddr{} }
func (failWriteConn) Close() error                     { return nil }

// errDeadlineConn is a net.Conn whose SetReadDeadline always fails, to
// reach the armIdle error branch.
type errDeadlineConn struct{}

func (errDeadlineConn) Read(_ []byte) (int, error) { return 0, io.EOF }
func (errDeadlineConn) Write(_ []byte) (int, error) {
	return 0, io.EOF
}
func (errDeadlineConn) SetReadDeadline(time.Time) error {
	return errors.New("simulated deadline failure")
}
func (errDeadlineConn) SetWriteDeadline(time.Time) error { return nil }
func (errDeadlineConn) SetDeadline(time.Time) error      { return nil }
func (errDeadlineConn) LocalAddr() net.Addr              { return fakeAddr{} }
func (errDeadlineConn) RemoteAddr() net.Addr             { return fakeAddr{} }
func (errDeadlineConn) Close() error                     { return nil }

// TestWriteMessageValidationBranches pins the two write-side rejections:
// only OpText/OpBinary may be written, and only messages within
// MaxMessageSize.
func TestWriteMessageValidationBranches(t *testing.T) {
	// Validation fires before any I/O, so a never-writable transport is
	// fine (and proves no frame was written).
	c := newRawConn(failWriteConn{}, failWriteConn{}, true, 1<<20, 0, 0)

	writeErr := c.WriteMessage(OpPing, nil)
	if writeErr == nil || !errors.Is(writeErr, errProtocol) {
		t.Fatalf("WriteMessage(OpPing) = %v, want errProtocol", writeErr)
	}

	// A message one byte over the limit must be rejected before any
	// frame is written.
	limited := newRawConn(failWriteConn{}, failWriteConn{}, true, 16, 0, 0)
	writeErr = limited.WriteMessage(OpText, make([]byte, 17))
	if writeErr == nil || !errors.Is(writeErr, errMessageTooBig) {
		t.Fatalf("WriteMessage over MaxMessageSize = %v, want errMessageTooBig", writeErr)
	}
}

// deadlineRecordConn is a net.Conn that records every write-deadline
// change, to pin the per-frame write-bound invariant of WriteMessage.
type deadlineRecordConn struct {
	deadlines []time.Time
}

func (d *deadlineRecordConn) Read(_ []byte) (int, error)  { return 0, io.EOF }
func (d *deadlineRecordConn) Write(_ []byte) (int, error) { return 0, io.EOF }
func (d *deadlineRecordConn) SetReadDeadline(_ time.Time) error {
	return nil
}
func (d *deadlineRecordConn) SetWriteDeadline(t time.Time) error {
	d.deadlines = append(d.deadlines, t)
	return nil
}
func (d *deadlineRecordConn) SetDeadline(_ time.Time) error { return nil }
func (d *deadlineRecordConn) LocalAddr() net.Addr           { return fakeAddr{} }
func (d *deadlineRecordConn) RemoteAddr() net.Addr          { return fakeAddr{} }
func (d *deadlineRecordConn) Close() error                  { return nil }

// TestWriteMessageClearsDeadlineOnCompressFailure pins the per-frame
// write-bound invariant on every exit path: a WriteMessage whose
// compression fails must leave no armed write deadline behind on the
// transport — the bound is per-write, cleared on return, so the next
// operation starts with a clean deadline state.
func TestWriteMessageClearsDeadlineOnCompressFailure(t *testing.T) {
	rec := &deadlineRecordConn{}
	c := newRawConn(rec, rec, true, 1<<20, 0, time.Second)
	// Force the compressor to fail at creation: an out-of-range flate
	// level makes flate.NewWriter reject, so compress returns before any
	// frame is written.
	c.deflateNegotiated = true
	c.compressLevel = 99

	writeErr := c.WriteMessage(OpText, []byte("hello"))
	if writeErr == nil {
		t.Fatal("WriteMessage = nil, want the compression failure")
	}
	if len(rec.deadlines) == 0 {
		t.Fatal("no write deadline recorded; expected the armed write bound")
	}
	if last := rec.deadlines[len(rec.deadlines)-1]; !last.IsZero() {
		t.Fatalf("last write deadline after the failed WriteMessage = %v, want it cleared (zero)", last)
	}
}

// TestCloseRejectsOutOfRangeCode pins the close-code range check in
// Shutdown: codes outside 1000-4999 are rejected before any I/O.
func TestCloseRejectsOutOfRangeCode(t *testing.T) {
	c := newRawConn(failWriteConn{}, failWriteConn{}, true, 1<<20, 0, 0)

	for _, code := range []int{999, 5000, 0} {
		closeErr := c.Shutdown(code, "bad")
		if closeErr == nil || !errors.Is(closeErr, errBadCloseCode) {
			t.Fatalf("Shutdown(%d) = %v, want errBadCloseCode", code, closeErr)
		}
	}
}

// TestReadFrameTruncatedHeader pins the header read failure at both layers: a
// stream that ends mid-header makes the codec report a wrapped I/O error rather
// than panic or hand back a nil frame, and the connection resolves that end of
// stream as an abnormal closure (RFC 6455 §7.1.5 — the missing Close frame is
// what the status describes, and a mid-frame drop is exactly that).
func TestReadFrameTruncatedHeader(t *testing.T) {
	_, codecErr := newTestCodec([]byte{0x81}, true).readFrame() // 1 of 2 header bytes
	if codecErr == nil || !strings.Contains(codecErr.Error(), "read frame header") {
		t.Fatalf("readFrame on truncated header = %v, want a header read error", codecErr)
	}

	_, _, connErr := newTestConn([]byte{0x81}, true).ReadMessage()
	code, _, ok := CloseCode(connErr)
	if !ok || code != StatusAbnormalClosure {
		t.Fatalf("ReadMessage on truncated header = %v (code %d, %v), want close 1006", connErr, code, ok)
	}
}

// TestFragmentChainAcrossThreeFrames pins the multi-fragment continuation
// path: a fragment that is neither first nor final must keep the
// reassembly going (the !fin branch of handleData).
func TestFragmentChainAcrossThreeFrames(t *testing.T) {
	// "he" (start, non-fin) + "ll" (continuation, non-fin) + "o!"
	// (continuation, fin). Unmasked, as a client reads them.
	frames := []byte{
		0x01, 0x02, 'h', 'e',
		0x00, 0x02, 'l', 'l',
		0x80, 0x02, 'o', '!',
	}
	c := newTestConn(frames, true)

	opcode, data, err := c.ReadMessage()
	if err != nil || opcode != OpText || string(data) != "hello!" {
		t.Fatalf("ReadMessage = (%d, %q, %v), want (1, \"hello!\", nil)", opcode, data, err)
	}
}

// TestHandshakeWrongHeaderValue pins the wrong-value (not just missing)
// rejection: headers that are present but do not contain the required
// token must be rejected with 400.
func TestHandshakeWrongHeaderValue(t *testing.T) {
	up := NewUpgrader(WithCheckOrigin(func(*http.Request) bool { return true }))
	mux := http.NewServeMux()
	mux.Handle("/ws", up.Handle(func(_ *http.Request, _ *Session) error {
		return nil
	}))
	s := httptest.NewServer(mux)
	defer s.Close()

	for name, header := range map[string]struct{ key, value string }{
		"Connection": {"Connection", "keep-alive"},
		"Upgrade":    {"Upgrade", "h2c"},
	} {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, s.URL+"/ws", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
			req.Header.Set("Sec-WebSocket-Version", "13")
			req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
			req.Header.Set(header.key, header.value)

			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("%s: %q -> status %d, want 400", header.key, header.value, resp.StatusCode)
			}
		})
	}
}

// TestWriteFramePayloadFailure pins the payload write error on both sides of
// the masking rule: a payload larger than the buffered writer flushes
// straight to the transport, so a failing transport surfaces as the payload
// error, not the flush error.
func TestWriteFramePayloadFailure(t *testing.T) {
	payload := make([]byte, 20<<10) // larger than the 16 KiB buffer

	// Client side (masked payload).
	clientFC := &frameCodec{bw: bufio.NewWriterSize(failWriteConn{}, bufSize), isClient: true, maxMsg: 1 << 20}
	writeErr := clientFC.writeFrame(OpBinary, payload, false, true)
	if writeErr == nil || !strings.Contains(writeErr.Error(), "payload") {
		t.Fatalf("masked writeFrame over failing transport = %v, want a payload write error", writeErr)
	}

	// Server side (unmasked payload).
	serverFC := &frameCodec{bw: bufio.NewWriterSize(failWriteConn{}, bufSize), isClient: false, maxMsg: 1 << 20}
	writeErr = serverFC.writeFrame(OpBinary, payload, false, true)
	if writeErr == nil || !strings.Contains(writeErr.Error(), "payload") {
		t.Fatalf("unmasked writeFrame over failing transport = %v, want a payload write error", writeErr)
	}

	// A second frame on the same codec hits bufio's sticky error at the
	// header write, reaching the header-error branch: once a flush has
	// failed, the buffered writer refuses every later write, starting
	// with the next frame's header.
	writeErr = clientFC.writeFrame(OpBinary, payload, false, true)
	if writeErr == nil || !strings.Contains(writeErr.Error(), "header") {
		t.Fatalf("second writeFrame on the same codec = %v, want a header write error", writeErr)
	}
}

// TestReadFrameTruncatedLength64 pins the 64-bit length read failure: a
// header announcing a 64-bit length with no following bytes must yield a
// wrapped I/O error.
func TestReadFrameTruncatedLength64(t *testing.T) {
	// 0x81 = fin+text, 0x7f = 127 = "next 8 bytes are the length" — but the
	// connection is closed before any length bytes arrive. Reading a frame
	// that the transport cut off is an abnormal closure (1006), not a clean
	// close: the peer dropped the connection mid-frame.
	c := newTestConn([]byte{0x81, 0x7f}, true)

	_, _, err := c.ReadMessage()
	if err == nil {
		t.Fatal("ReadMessage on a truncated 64-bit length returned no error")
	}
	if code, _, ok := CloseCode(err); !ok || code != StatusAbnormalClosure {
		t.Fatalf("ReadMessage = %v, want close code 1006 (abnormal closure)", err)
	}
}

// TestArmIdleDeadlineFailure pins the armIdle error branch: a transport
// that refuses SetReadDeadline must fail the read, not panic or retry.
func TestArmIdleDeadlineFailure(t *testing.T) {
	c := newSession(newRawConn(errDeadlineConn{}, errDeadlineConn{}, true, 1<<20, time.Second, 0), nil)

	_, _, err := c.ReadMessage()
	if err == nil || !strings.Contains(err.Error(), "simulated deadline failure") {
		t.Fatalf("ReadMessage with failing SetReadDeadline = %v, want the deadline error", err)
	}
}

// TestPongReplyFailure pins the ping->pong write failure: receiving a ping
// whose pong cannot be written must end the session with that error.
func TestPongReplyFailure(t *testing.T) {
	nc := &firstPingThenEOFConn{}
	c := newSession(newRawConn(nc, nc, true, 1<<20, 0, 0), nil)

	_, _, err := c.ReadMessage()
	if err == nil || !strings.Contains(err.Error(), "simulated write failure") {
		t.Fatalf("ReadMessage on ping with failing pong = %v, want the write error", err)
	}
}

// firstPingThenEOFConn returns one ping frame, then EOF forever, and
// never lets a write through.
type firstPingThenEOFConn struct{ served bool }

func (f *firstPingThenEOFConn) Read(p []byte) (int, error) {
	if !f.served {
		f.served = true

		return copy(p, []byte{0x89, 0x00}), nil // ping, empty payload
	}

	return 0, io.EOF
}
func (f *firstPingThenEOFConn) Write(_ []byte) (int, error) {
	return 0, errors.New("simulated write failure")
}
func (f *firstPingThenEOFConn) SetReadDeadline(time.Time) error { return nil }
func (f *firstPingThenEOFConn) SetWriteDeadline(time.Time) error {
	return nil
}
func (f *firstPingThenEOFConn) SetDeadline(time.Time) error { return nil }
func (f *firstPingThenEOFConn) LocalAddr() net.Addr         { return fakeAddr{} }
func (f *firstPingThenEOFConn) RemoteAddr() net.Addr        { return fakeAddr{} }
func (f *firstPingThenEOFConn) Close() error                { return nil }

// probePingConn blocks Read until its read deadline fires, then reports a
// timeout; its writes always fail. With a short idle window this drives
// the keepalive probe: the first silence fires a probe ping, and the
// failing ping write must end the session.
type probePingConn struct {
	mu sync.Mutex
	rl time.Time
}

func (p *probePingConn) Read(_ []byte) (int, error) {
	p.mu.Lock()
	dl := p.rl
	p.mu.Unlock()
	if dl.IsZero() {
		return 0, io.EOF
	}
	<-time.After(time.Until(dl))

	return 0, os.ErrDeadlineExceeded
}
func (p *probePingConn) Write(_ []byte) (int, error) {
	return 0, errors.New("simulated write failure")
}
func (p *probePingConn) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rl = t
	return nil
}
func (p *probePingConn) SetWriteDeadline(time.Time) error { return nil }
func (p *probePingConn) SetDeadline(time.Time) error      { return nil }
func (p *probePingConn) LocalAddr() net.Addr              { return fakeAddr{} }
func (p *probePingConn) RemoteAddr() net.Addr             { return fakeAddr{} }
func (p *probePingConn) Close() error                     { return nil }

// TestProbePingWriteFailure pins the keepalive probe's write failure:
// silence reaches the idle window, the probe ping cannot be written, and
// the session ends with that error (not a hang and not a kill).
func TestProbePingWriteFailure(t *testing.T) {
	pc := &probePingConn{}
	c := newSession(newRawConn(pc, pc, true, 1<<20, 40*time.Millisecond, 0), nil)

	_, _, err := c.ReadMessage()
	if err == nil || !strings.Contains(err.Error(), "simulated write failure") {
		t.Fatalf("ReadMessage after probe ping failure = %v, want the write error", err)
	}
}

// TestSanitizeLimits pins the option-limit guard: a non-positive message
// size, a negative idle window, or a negative write bound falls back to the
// library default rather than degrading to "no limit" or "disabled", while
// zero keeps its documented meanings (disabled keepalive, unbounded
// writes).
func TestSanitizeLimits(t *testing.T) {
	up := NewUpgrader(
		WithMaxMessageSize(0),
		WithMaxMessageSize(-1),
		WithIdleTimeout(-time.Second),
		WithWriteTimeout(-time.Second),
	)
	if up.maxMessageSize != defaultMaxMessageSize {
		t.Errorf("maxMessageSize = %d, want default %d", up.maxMessageSize, defaultMaxMessageSize)
	}
	if up.idleTimeout != defaultIdleTimeout {
		t.Errorf("idleTimeout = %v, want default %v", up.idleTimeout, defaultIdleTimeout)
	}
	if up.writeTimeout != defaultWriteTimeout {
		t.Errorf("writeTimeout = %v, want default %v", up.writeTimeout, defaultWriteTimeout)
	}

	// Explicit zeros are preserved: they are documented settings, not
	// misconfiguration.
	up = NewUpgrader(WithMaxMessageSize(1<<20), WithIdleTimeout(0), WithWriteTimeout(0))
	if up.maxMessageSize != 1<<20 || up.idleTimeout != 0 || up.writeTimeout != 0 {
		t.Errorf("explicit values not preserved: max=%d idle=%v write=%v",
			up.maxMessageSize, up.idleTimeout, up.writeTimeout)
	}

	// A size above the platform int range is clamped instead of left to
	// truncate — the guards convert the limit to int and readFramePayload
	// sizes its buffer from it, and the clamp is also the only thing
	// between a configured limit this large and a panic in make().
	up = NewUpgrader(WithMaxMessageSize(math.MaxInt64))
	if up.maxMessageSize != math.MaxInt {
		t.Errorf("maxMessageSize = %d, want the math.MaxInt clamp %d", up.maxMessageSize, math.MaxInt)
	}
}

// TestWriteRejectsDataStartDuringFragment: while a fragmented message is in
// progress, a new data message must not be started (RFC 6455 §5.4) — not via
// WriteFrame and not via WriteMessage. Continuations and control frames
// remain legal mid-fragment.
func TestWriteRejectsDataStartDuringFragment(t *testing.T) {
	t.Parallel()
	raw := newTestRawConn(nil, true)
	startErr := raw.WriteFrame(OpBinary, []byte("start"), true)
	if startErr != nil {
		t.Fatalf("fragment start: %v", startErr)
	}
	newFrameErr := raw.WriteFrame(OpBinary, []byte("new"), false)
	if newFrameErr == nil {
		t.Error("WriteFrame started a new data message while another was mid-fragment")
	}
	newMsgErr := raw.WriteMessage(OpBinary, []byte("new"))
	if newMsgErr == nil {
		t.Error("WriteMessage started a new data message while another was mid-fragment")
	}
	// Control traffic stays legal mid-fragment (RFC 6455 §5.5).
	pingErr := raw.Ping(nil)
	if pingErr != nil {
		t.Errorf("ping mid-fragment must stay legal: %v", pingErr)
	}
	// Finishing the fragment re-opens normal writes.
	fresh := newTestRawConn(nil, true)
	freshStartErr := fresh.WriteFrame(OpBinary, []byte("start"), true)
	if freshStartErr != nil {
		t.Fatalf("fragment start (fresh): %v", freshStartErr)
	}
	contErr := fresh.WriteFrame(OpContinuation, []byte("end"), false)
	if contErr != nil {
		t.Fatalf("continuation: %v", contErr)
	}
	nextErr := fresh.WriteMessage(OpBinary, []byte("next"))
	if nextErr != nil {
		t.Errorf("write after the fragment completed: %v", nextErr)
	}
}

// TestWriteFragmentedMessageAccounting pins the write-side per-message
// accounting: a fragmented message is bounded as a whole, exactly as the
// read side bounds its reassembly. A continuation whose arrival would push
// the running total past the limit is refused before it reaches the wire —
// and the refused sequence stays refused (the fragments already written
// remain on the wire, so starting a new data message would corrupt the
// peer's view; ending the connection is the honest escape).
func TestWriteFragmentedMessageAccounting(t *testing.T) {
	t.Parallel()

	// The full chain through one message boundary.
	chain := func() (*RawConn, *fakeConn) {
		fc := &fakeConn{}
		return newRawConn(fc, fc, true, 10, 0, 0), fc
	}

	t.Run("within limit", func(t *testing.T) {
		t.Parallel()
		raw, _ := chain()
		startErr := raw.WriteFrame(OpBinary, make([]byte, 6), true)
		if startErr != nil {
			t.Fatalf("fragment start: %v", startErr)
		}
		// A 4-byte final fragment brings the total to exactly 10.
		finalErr := raw.WriteFrame(OpContinuation, make([]byte, 4), false)
		if finalErr != nil {
			t.Fatalf("final fragment within limit: %v", finalErr)
		}
	})
	t.Run("over limit refused", func(t *testing.T) {
		t.Parallel()
		raw, fc := chain()
		startErr := raw.WriteFrame(OpBinary, make([]byte, 6), true)
		if startErr != nil {
			t.Fatalf("fragment start: %v", startErr)
		}
		wireBefore := len(fc.written)
		err := raw.WriteFrame(OpContinuation, make([]byte, 6), false)
		if err == nil || !errors.Is(err, errMessageTooBig) {
			t.Fatalf("over-limit continuation: %v, want errMessageTooBig", err)
		}
		if !strings.Contains(err.Error(), "message of 12 bytes exceeds the 10 byte limit") {
			t.Fatalf("error = %q, want the 12-byte message called out against the 10-byte limit", err.Error())
		}
		// The refused fragment never reached the wire: the peer still
		// holds exactly the start frame.
		if len(fc.written) != wireBefore {
			t.Fatalf("wire grew by %d bytes for a refused fragment", len(fc.written)-wireBefore)
		}
		// The sequence stays open and tracked: a new data message is
		// refused as in progress, while a 4-byte final fragment (the
		// running total 10, exactly the limit) goes out — the wire never
		// carries a message the limit would refuse.
		newErr := raw.WriteFrame(OpBinary, []byte("new"), false)
		if newErr == nil || !errors.Is(newErr, errProtocol) {
			t.Fatalf("new message mid-sequence after refusal: %v, want errProtocol", newErr)
		}
		finalErr := raw.WriteFrame(OpContinuation, make([]byte, 4), false)
		if finalErr != nil {
			t.Fatalf("final fragment within limit: %v", finalErr)
		}
	})
	t.Run("state resets after completion", func(t *testing.T) {
		t.Parallel()
		raw, _ := chain()
		frameErr := raw.WriteFrame(OpText, []byte("hello"), false)
		if frameErr != nil {
			t.Fatalf("single-frame text: %v", frameErr)
		}
		// A fresh fragmented chain on the same connection is legal, and
		// completes.
		startErr := raw.WriteFrame(OpBinary, make([]byte, 4), true)
		if startErr != nil {
			t.Fatalf("fragment start after completion: %v", startErr)
		}
		finalErr := raw.WriteFrame(OpContinuation, make([]byte, 6), false)
		if finalErr != nil {
			t.Fatalf("final fragment after completion: %v", finalErr)
		}
	})
}

// TestReadFrameRejectsNonminimalLength: RFC 6455 §5.2 requires the smallest
// length encoding. The 16-bit form below 126 and the 64-bit form below 65536
// must be rejected; the canonical boundary forms stay accepted.
func TestReadFrameRejectsNonminimalLength(t *testing.T) {
	t.Parallel()
	// One-byte payload in the 16-bit form: must be rejected.
	c := newTestCodec([]byte{0x82, 0x7e, 0x00, 0x01, 0x58}, true)
	_, frame16Err := c.readFrame()
	if frame16Err == nil {
		t.Error("16-bit length form for a 1-byte payload accepted; want protocol rejection")
	}
	// One-byte payload in the 64-bit form: must be rejected.
	c = newTestCodec([]byte{0x82, 0x7f, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x58}, true)
	_, frame64Err := c.readFrame()
	if frame64Err == nil {
		t.Error("64-bit length form for a 1-byte payload accepted; want protocol rejection")
	}
	// Boundary: exactly 126 bytes must use the 16-bit form and is legal.
	payload := make([]byte, 126)
	for i := range payload {
		payload[i] = 0xa5
	}
	wire := append([]byte{0x82, 0x7e, 0x00, 0x7e}, payload...)
	c = newTestCodec(wire, true)
	f, err := c.readFrame()
	if err != nil || len(f.payload) != 126 {
		t.Fatalf("canonical 16-bit form for 126 bytes: (%+v, %v), want the 126-byte payload", f, err)
	}
}
