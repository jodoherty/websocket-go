package ws

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// benchPayload is a 1 KiB ASCII payload: these benchmarks exercise the
// text path, so it must stay valid UTF-8 (RFC 6455 §5.6).
func benchPayload() []byte { return bytes.Repeat([]byte("0123456789abcdef"), 64) }

// discardW is a writer that throws data away; it lets the write benchmarks
// measure framing, not the sink.
type discardW struct{}

func (discardW) Write(p []byte) (int, error) { return len(p), nil }

// encodeOneFrame encodes one frame off-timer so the read benchmarks can
// loop over a fixed input.
func encodeOneFrame(b *testing.B, isClient bool, payload []byte) []byte {
	b.Helper()
	var buf bytes.Buffer
	fc := &frameCodec{bw: bufio.NewWriterSize(&buf, 16<<10), isClient: isClient, maxMsg: 1 << 20}
	writeErr := fc.writeFrame(OpText, payload, false, true)
	if writeErr != nil {
		b.Fatalf("encodeOneFrame: %v", writeErr)
	}
	return buf.Bytes()
}

// BenchmarkFrameCodecWrite measures encoding one 1 KiB text frame, on both
// sides of the masking rule (the client side does a random mask + XOR copy,
// the server side writes the payload directly).
func BenchmarkFrameCodecWrite(b *testing.B) {
	payload := benchPayload()
	for name, isClient := range map[string]bool{
		"ClientMasked": true,
		"ServerPlain":  false,
	} {
		b.Run(name, func(b *testing.B) {
			fc := &frameCodec{bw: bufio.NewWriterSize(discardW{}, 16<<10), isClient: isClient, maxMsg: 1 << 20}
			b.SetBytes(int64(len(payload)))
			b.ResetTimer()
			for range b.N {
				writeErr := fc.writeFrame(OpText, payload, false, true)
				if writeErr != nil {
					b.Fatal(writeErr)
				}
			}
		})
	}
}

// BenchmarkFrameCodecRead measures decoding one 1 KiB text frame, again on
// both sides of the masking rule. The reported ~3 allocs/op are benchmark
// setup, not the codec: each iteration allocates a fresh frameCodec (which
// escapes to the heap) and a fresh bytes.NewReader. The authoritative
// steady-state number — exactly 1 alloc/op, the payload — is pinned by
// TestReadFrameAllocationBudget in memory_test.go.
func BenchmarkFrameCodecRead(b *testing.B) {
	payload := benchPayload()
	for name, isClient := range map[string]bool{
		"ClientReadsPlain":  true,  // we are the client: peer frames are unmasked
		"ServerReadsMasked": false, // we are the server: peer frames are masked
	} {
		encoded := encodeOneFrame(b, !isClient, payload) // the peer's encoding
		b.Run(name, func(b *testing.B) {
			br := bufio.NewReaderSize(bytes.NewReader(encoded), 16<<10)
			b.SetBytes(int64(len(payload)))
			b.ResetTimer()
			for range b.N {
				fc := &frameCodec{br: br, isClient: isClient, maxMsg: 1 << 20}
				f, err := fc.readFrame()
				if err != nil {
					b.Fatal(err)
				}
				if !bytes.Equal(f.payload, payload) {
					b.Fatal("payload mismatch")
				}
				br.Reset(bytes.NewReader(encoded))
			}
		})
	}
}

// BenchmarkConnRoundTrip measures the steady-state per-message cost across
// the stack: client WriteMessage → wire bytes → server ReadMessage over an
// in-memory pipe. The synchronous pipe makes each write block until the
// server has read it, so the loop is a true round trip without any
// bookkeeping channel; one pipe pair serves the whole benchmark.
func BenchmarkConnRoundTrip(b *testing.B) {
	payload := benchPayload()
	sr, cr := net.Pipe()
	server := newSession(newRawConn(sr, sr, false, 1<<20, 0, 0), nil)
	client := newSession(newRawConn(cr, cr, true, 1<<20, 0, 0), nil)
	defer sayGoodbye(client, StatusNormalClosure, "")
	defer sayGoodbye(server, StatusNormalClosure, "")

	go func() {
		for range b.N {
			op, data, err := server.ReadMessage()
			if err != nil || op != OpText || !bytes.Equal(data, payload) {
				b.Errorf("server read: op=%d err=%v", op, err)
				return
			}
		}
		<-drain(b, server) // consume the close frame the client sends
	}()
	// net.Pipe is bidirectional: a frame written on sr is read from cr, and
	// vice versa, so every write needs a reader on the other end. Without
	// this one, the teardown close frames sit out the full closeWriteTimeout
	// (and the harness re-enters this function per b.N ramp phase, so the
	// stall would repeat on every phase).
	_ = drain(b, client)
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for range b.N {
		writeErr := client.WriteMessage(OpText, payload)
		if writeErr != nil {
			b.Fatalf("client write: %v", writeErr)
		}
	}
	b.StopTimer()
	// Let the server finish its last read before the teardown close.
	// (The synchronous pipe already guarantees each write was consumed.)
}

// BenchmarkHandshake pins the per-connection open cost on both sides: the
// server validates the request headers and writes the 101, the client builds
// the opening request and verifies the 101 (accept key, upgrade headers,
// subprotocol, extensions). A handshake flood multiplies this cost, so a
// regression here — a stray allocation, an accidental lock, a quadratic
// header scan — becomes resource amplification.
func BenchmarkHandshake(b *testing.B) {
	b.Run("Server", func(b *testing.B) {
		req := httptest.NewRequest(http.MethodGet, "/ws", nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Version", websocketVer)
		req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		rec := httptest.NewRecorder()
		accept := acceptKey(req.Header.Get("Sec-WebSocket-Key"))

		b.ResetTimer()
		for range b.N {
			sr, cr := net.Pipe()
			// net.Pipe writes block until the other end has a reader, so
			// the 101 write needs one.
			sinkDone := make(chan struct{})
			go func() {
				_, _ = io.Copy(io.Discard, cr)
				close(sinkDone)
			}()
			key, rejection := checkHandshakeHeaders(rec, req)
			if rejection != nil || key == "" {
				b.Fatalf("server handshake: %v", rejection)
			}
			writeErr := writeSwitchingProtocols(sr, "", accept, "")
			if writeErr != nil {
				b.Fatalf("write 101: %v", writeErr)
			}
			_ = sr.Close()
			<-sinkDone
			_ = cr.Close()
		}
	})
	b.Run("Client", func(b *testing.B) {
		b.ResetTimer()
		for range b.N {
			var reqBuf bytes.Buffer
			key, err := writeHandshakeRequest(&reqBuf, "/ws", "example.com", nil, false, nil)
			if err != nil {
				b.Fatalf("write request: %v", err)
			}
			var respBuf bytes.Buffer
			respBuf.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
			respBuf.WriteString("Upgrade: websocket\r\n")
			respBuf.WriteString("Connection: Upgrade\r\n")
			respBuf.WriteString("Sec-WebSocket-Accept: " + acceptKey(key) + "\r\n\r\n")
			_, _, err = readHandshakeResponse(bufio.NewReader(&respBuf), key, nil, false)
			if err != nil {
				b.Fatalf("read response: %v", err)
			}
		}
	})
}

// BenchmarkClose pins the fast close path: with the peer draining, the close
// frame and the ack are both consumed immediately, so neither side touches
// the bounded closeWriteTimeout. The bounded path (a stalled transport) is
// a correctness bound pinned by TestWriteDeadlineUnsticksClose, not a
// benchmark — measuring it would cost one full closeWriteTimeout per b.N
// ramp phase.
func BenchmarkClose(b *testing.B) {
	b.ResetTimer()
	for range b.N {
		sr, cr := net.Pipe()
		server := newSession(newRawConn(sr, sr, false, 1<<20, 0, 0), nil)
		client := newSession(newRawConn(cr, cr, true, 1<<20, 0, 0), nil)
		// Both directions need a reader (net.Pipe is bidirectional), or
		// the close frame and the ack each sit out closeWriteTimeout.
		serverDrain := drain(b, server)
		clientDrain := drain(b, client)
		b.StartTimer()
		shutdownErr := client.Shutdown(StatusNormalClosure, "")
		b.StopTimer()
		<-serverDrain
		<-clientDrain
		if shutdownErr != nil {
			b.Fatalf("shutdown: got %v, want the close frame written", shutdownErr)
		}
		_ = client.Close()
	}
}

// BenchmarkAcceptKey measures the handshake accept-key computation. It is
// SHA-1 over ~36 bytes, so it should be far cheaper than any frame work —
// a regression here would point at an accidental allocation or copy.
func BenchmarkAcceptKey(b *testing.B) {
	key := "dGhlIHNhbXBsZSBub25jZQ=="
	b.ResetTimer()
	for range b.N {
		_ = acceptKey(key)
	}
}

// BenchmarkDecompressHighRatio measures the rejected path of a small,
// high-ratio compressed message: the wire is a few dozen kilobytes and the
// payload it stands for is orders of magnitude larger, past maxMessageSize.
// The boundary probe has to reach the size bound and stop, so the cost per
// message tracks the connection's bound and not the peer's payload — the three
// cases inflate to 1 MiB, 16 MiB and 64 MiB at a 64 KiB limit and cost the same.
// The counter side of this is pinned by TestProbeInflateWorkIsCappedBySizeLimit
// (model/cost/LEDGER.json, ENV:inflate-probe-work); this is the same fact on a
// time axis, for regression watching rather than for the gate.
func BenchmarkDecompressHighRatio(b *testing.B) {
	const limit = 64 << 10

	for _, inflated := range []int{1 << 20, 16 << 20, 64 << 20} {
		wire := zerosStream(b, inflated)

		b.Run(fmt.Sprintf("%dMiB-inflated", inflated>>20), func(b *testing.B) {
			raw := compressedConn(limit)

			b.ReportAllocs()
			b.ResetTimer()

			for range b.N {
				// The per-connection lifetime budget fires after a few
				// iterations of a search-heavy wire on one connection;
				// this benchmark measures the per-message cost, so reset
				// the cumulative counter each iteration.
				raw.inflateProbe.total = 0
				_, err := raw.decompress(wire)
				if !errors.Is(err, errMessageTooBig) {
					b.Fatalf("decompress(%d MiB inflated) = %v, want errMessageTooBig", inflated>>20, err)
				}
			}

			b.SetBytes(int64(len(wire)))
		})
	}
}
