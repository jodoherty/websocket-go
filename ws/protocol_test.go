package ws

// protocol_test.go pins the RFC 6455 §4.1 handshake-validation rules and
// the §7.1.5/§7.4 close-frame status-code rules: a close frame must carry
// a usable status code or the connection is failed with 1002, and codes
// that must not be set on the wire (1004, 1005, 1006, 1015) are never
// sent.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // RFC 6455 mandates SHA-1 in the handshake
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// acceptAnyOrigin accepts every Origin; these tests exercise protocol
// validation, not origin policy.
func acceptAnyOrigin(*http.Request) bool { return true }

// maskedCloseFrame builds a masked client→server close frame with the
// given raw payload.
func maskedCloseFrame(payload []byte) []byte {
	mask := [4]byte{0xde, 0xad, 0xbe, 0xef}
	// A close payload is at most 125 bytes, so the length fits a byte.
	buf := []byte{0x88, byte(len(payload)) | 0x80} //nolint:gosec // close payload <= 125
	buf = append(buf, mask[:]...)
	for i := range payload {
		buf = append(buf, payload[i]^mask[i&3])
	}

	return buf
}

// closeReply extracts the payload of the close frame the server wrote to
// fc, if it wrote one.
func closeReply(fc *fakeConn) (payload []byte, ok bool) {
	data := fc.written
	if len(data) < 2 || Op(data[0]&0x0f) != OpClose || data[1]&0x80 != 0 {
		return nil, false
	}
	ln := int(data[1] & 0x7f)
	if len(data) < 2+ln {
		return nil, false
	}

	return data[2 : 2+ln], true
}

// replyCode returns the status code in a close reply payload, or -1 for an
// empty payload (no status).
func replyCode(payload []byte) int {
	if len(payload) < closeCodeBytes {
		return -1
	}

	return int(binary.BigEndian.Uint16(payload[:closeCodeBytes]))
}

// runPeerClose feeds one masked close frame to a fresh server-side Conn
// and reports the ReadMessage outcome and the status code of the close
// reply on the wire.
func runPeerClose(t *testing.T, payload []byte) (string, int) {
	t.Helper()
	fc := &fakeConn{data: maskedCloseFrame(payload)}
	c := newSession(newRawConn(fc, fc, false, 1<<20, 0, 0), nil)
	_, _, err := c.ReadMessage()
	errStr := "nil"
	if err != nil {
		errStr = err.Error()
	}
	reply, ok := closeReply(fc)
	if !ok {
		t.Fatalf("server wrote no close reply; read error %q", errStr)
	}

	return errStr, replyCode(reply)
}

// TestMCDCCloseCode traces
// "code >= closeCodeMin && code <= closeCodeMax && !mustNotSetCloseCode(code)".
func TestMCDCCloseCode(t *testing.T) {
	t.Parallel()

	t.Run("min", func(t *testing.T) {
		t.Parallel()
		// code 999 (below 1000) fails with 1002; 1000 closes normally and
		// is echoed.
		errStr, reply := runPeerClose(t, []byte{0x03, 0xe7}) // 999
		if !strings.Contains(errStr, "unusable status code 999") {
			t.Fatalf("999: %q, want unusable status code 999", errStr)
		}
		if reply != StatusProtocolError {
			t.Fatalf("999: reply %d, want 1002", reply)
		}
		errStr, reply = runPeerClose(t, []byte{0x03, 0xe8}) // 1000
		if errStr != "EOF" {
			t.Fatalf("1000: %q, want clean close (io.EOF)", errStr)
		}
		if reply != StatusNormalClosure {
			t.Fatalf("1000: reply %d, want 1000", reply)
		}
	})

	t.Run("max", func(t *testing.T) {
		t.Parallel()
		// code 5000 (above 4999) fails with 1002; 1000 closes normally.
		errStr, reply := runPeerClose(t, []byte{0x13, 0x88}) // 5000
		if !strings.Contains(errStr, "unusable status code 5000") {
			t.Fatalf("5000: %q, want unusable status code 5000", errStr)
		}
		if reply != StatusProtocolError {
			t.Fatalf("5000: reply %d, want 1002", reply)
		}
		_, reply = runPeerClose(t, []byte{0x03, 0xe8}) // 1000
		if reply != StatusNormalClosure {
			t.Fatalf("1000: reply %d, want 1000", reply)
		}
	})

	t.Run("forbidden", func(t *testing.T) {
		t.Parallel()
		// 1004, 1005, 1006, 1015 must not be set as a status on the wire:
		// the connection fails with 1002 and the code is not echoed.
		for _, code := range []int{1004, 1005, 1006, 1015} {
			// Codes in 1000-4999 fit two bytes.
			errStr, reply := runPeerClose(t, []byte{byte(code >> 8), byte(code)}) //nolint:gosec // 1000 <= code <= 4999
			if !strings.Contains(errStr, fmt.Sprintf("unusable status code %d", code)) {
				t.Fatalf("code %d: %q, want unusable status code %d", code, errStr, code)
			}
			if reply != StatusProtocolError {
				t.Fatalf("code %d: reply %d, want 1002 (not echoed)", code, reply)
			}
		}
		_, reply := runPeerClose(t, []byte{0x03, 0xe8}) // 1000
		if reply != StatusNormalClosure {
			t.Fatalf("1000: reply %d, want 1000", reply)
		}
	})

	t.Run("oneByte", func(t *testing.T) {
		t.Parallel()
		// A close frame with a 1-byte payload is a protocol error (§7.1.5),
		// not a "no status" close.
		errStr, reply := runPeerClose(t, []byte{0x03})
		if !strings.Contains(errStr, "one-byte payload") {
			t.Fatalf("1-byte payload: %q, want one-byte payload protocol error", errStr)
		}
		if reply != StatusProtocolError {
			t.Fatalf("1-byte payload: reply %d, want 1002", reply)
		}
	})

	t.Run("noStatus", func(t *testing.T) {
		t.Parallel()
		// An empty payload closes normally (io.EOF); the reply carries no
		// status.
		errStr, reply := runPeerClose(t, nil)
		if errStr != "EOF" {
			t.Fatalf("no status: %q, want clean close (io.EOF)", errStr)
		}
		if reply != -1 {
			t.Fatalf("no status: reply code %d, want empty payload", reply)
		}
	})

	t.Run("goingAway", func(t *testing.T) {
		t.Parallel()
		// A usable code is echoed back and reported with its reason.
		errStr, reply := runPeerClose(t, []byte{0x03, 0xe9, 'g', 'b', 'y'}) // 1001 "gby"
		if !strings.Contains(errStr, "closed with code 1001") {
			t.Fatalf("1001: %q, want closed with code 1001", errStr)
		}
		if reply != StatusGoingAway {
			t.Fatalf("1001: reply %d, want 1001", reply)
		}
	})
}

// TestPeerCloseEchoesAcceptedCodes pins the intentional echo posture: an
// inbound close frame carrying a usable code — the IANA-reviewed
// 1000–2999 range included — is delivered to the application AND echoed
// back on the wire. Browsers do the same, and the peer's payload is the
// authority for the closing exchange, so the answer frame answers it
// rather than downgrading it. Records that the echo is deliberate; a
// change here must be a declared decision.
func TestPeerCloseEchoesAcceptedCodes(t *testing.T) {
	t.Parallel()

	for _, code := range []int{1001, 1016, 2000, 2999, 3000, 3999, 4999} {
		t.Run(fmt.Sprintf("code=%d", code), func(t *testing.T) {
			t.Parallel()
			payload := make([]byte, 2)
			payload[0] = byte(code >> 8) //nolint:gosec // code fits two bytes by construction
			payload[1] = byte(code)      //nolint:gosec // code fits two bytes by construction
			errStr, reply := runPeerClose(t, payload)
			if errStr == "EOF" {
				t.Fatalf("code %d: connection reported clean, want the frame's code delivered", code)
			}
			if reply != code {
				t.Fatalf("code %d: reply %d, want the peer's code echoed", code, reply)
			}
		})
	}
}

// TestLocalCloseForbiddenCodes checks that local Close never puts a
// must-not-set code on the wire: the close frame goes out with an empty
// payload.
func TestLocalCloseForbiddenCodes(t *testing.T) {
	t.Parallel()
	for _, code := range []int{1004, StatusNoStatusReceived, StatusAbnormalClosure, 1015} {
		fc := &fakeConn{}
		c := newRawConn(fc, fc, false, 1<<20, 0, 0)
		sayGoodbye(c, code, "reason")
		reply, ok := closeReply(fc)
		if !ok {
			t.Fatalf("code %d: no close frame written", code)
		}
		if len(reply) != 0 {
			t.Fatalf("code %d: close payload %q, want empty (code not set on the wire)", code, reply)
		}
	}
	// A normal code still carries code + reason.
	fc := &fakeConn{}
	c := newRawConn(fc, fc, false, 1<<20, 0, 0)
	sayGoodbye(c, StatusGoingAway, "later")
	if reply, ok := closeReply(fc); !ok || replyCode(reply) != StatusGoingAway {
		t.Fatalf("1001: reply %q ok=%v, want code 1001", reply, ok)
	}
}

// TestMCDCWebSocketKey traces
// "decodeErr != nil || len(raw) != wsKeyBytes".
func TestMCDCWebSocketKey(t *testing.T) {
	t.Parallel()
	// status performs a raw handshake with the given Sec-WebSocket-Key
	// against a fresh server and reports the HTTP status of the reply.
	status := func(t *testing.T, key string) int {
		t.Helper()
		up := NewUpgrader(WithCheckOrigin(acceptAnyOrigin))
		srv := httptest.NewServer(up.Handle(func(_ *http.Request, _ *Session) error { return nil }))
		t.Cleanup(srv.Close)
		host := srv.URL[len("http://"):]
		conn, err := net.Dial("tcp", host)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n"+
			"Upgrade: websocket\r\nConnection: Upgrade\r\n"+
			"Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", host, key)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("read handshake response: %v", err)
		}
		if resp.Body != nil {
			_ = resp.Body.Close()
		}

		return resp.StatusCode
	}

	t.Run("decode", func(t *testing.T) {
		t.Parallel()
		// "!!!!" is not base64 at all: 400. The RFC sample key is: 101.
		if got := status(t, "!!!!"); got != http.StatusBadRequest {
			t.Fatalf("invalid base64 key: status %d, want 400", got)
		}
		if got := status(t, "dGhlIHNhbXBsZSBub25jZQ=="); got != http.StatusSwitchingProtocols {
			t.Fatalf("valid key: status %d, want 101", got)
		}
	})

	t.Run("len", func(t *testing.T) {
		t.Parallel()
		// "QUFB" decodes to 3 bytes, not 16: 400. The RFC sample key
		// decodes to 16: 101.
		if got := status(t, "QUFB"); got != http.StatusBadRequest {
			t.Fatalf("3-byte key: status %d, want 400", got)
		}
		if got := status(t, "dGhlIHNhbXBsZSBub25jZQ=="); got != http.StatusSwitchingProtocols {
			t.Fatalf("16-byte key: status %d, want 101", got)
		}
	})
}

// TestSubprotocolEcho pins the client-side rule from RFC 6455 §1.9: the
// 101 response may select no subprotocol, or exactly one of the tokens the
// client offered. A token the client never offered — or several at once —
// fails the dial, because a server that chooses a protocol on its own
// cannot be trusted with the negotiation.
func TestSubprotocolEcho(t *testing.T) {
	t.Parallel()

	// dialEcho answers one handshake with a 101 that carries the given
	// Sec-WebSocket-Protocol header ("" = no header) and reports the Dial
	// outcome.
	dialEcho := func(t *testing.T, offered []string, echo string) (*Session, error) {
		t.Helper()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		go func() {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			req, err := http.ReadRequest(bufio.NewReader(conn))
			if err != nil {
				return
			}
			sum := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + wsGUID)) //nolint:gosec // RFC 6455 mandates SHA-1
			accept := base64.StdEncoding.EncodeToString(sum[:])
			var b strings.Builder
			b.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
			b.WriteString("Upgrade: websocket\r\n")
			b.WriteString("Connection: Upgrade\r\n")
			if echo != "" {
				fmt.Fprintf(&b, "Sec-WebSocket-Protocol: %s\r\n", echo)
			}
			fmt.Fprintf(&b, "Sec-WebSocket-Accept: %s\r\n\r\n", accept)
			_, _ = conn.Write([]byte(b.String()))
			time.Sleep(time.Second) // hold the connection while the client verifies
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return Dial(ctx, "ws://"+l.Addr().String(), WithSubprotocols(offered...))
	}

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		// No selection: the dial succeeds and Subprotocol() is empty.
		c, err := dialEcho(t, []string{"chat.v1"}, "")
		if err != nil {
			t.Fatalf("no selection: %v, want success", err)
		}
		defer sayGoodbye(c, StatusNormalClosure, "")
		if got := c.Subprotocol(); got != "" {
			t.Fatalf("Subprotocol() = %q, want empty", got)
		}
	})

	t.Run("offered", func(t *testing.T) {
		t.Parallel()
		// The one token offered: the dial succeeds with it selected.
		c, err := dialEcho(t, []string{"chat.v1", "chat.v2"}, "chat.v2")
		if err != nil {
			t.Fatalf("offered token: %v, want success", err)
		}
		defer sayGoodbye(c, StatusNormalClosure, "")
		if got := c.Subprotocol(); got != "chat.v2" {
			t.Fatalf("Subprotocol() = %q, want chat.v2", got)
		}
	})

	t.Run("unoffered", func(t *testing.T) {
		t.Parallel()
		// A token the client never offered: the dial fails.
		_, err := dialEcho(t, []string{"chat.v1"}, "other")
		if err == nil || !strings.Contains(err.Error(), "unoffered subprotocol") {
			t.Fatalf("unoffered token: %v, want unoffered subprotocol rejection", err)
		}
	})

	t.Run("neverOffered", func(t *testing.T) {
		t.Parallel()
		// The client offered nothing, so any selection is unoffered.
		_, err := dialEcho(t, nil, "evil")
		if err == nil || !strings.Contains(err.Error(), "unoffered subprotocol") {
			t.Fatalf("no offer, server echo: %v, want unoffered subprotocol rejection", err)
		}
	})

	t.Run("multiple", func(t *testing.T) {
		t.Parallel()
		// Several selections at once: the dial fails.
		_, err := dialEcho(t, []string{"a", "b"}, "a, b")
		if err == nil || !strings.Contains(err.Error(), "multiple subprotocols") {
			t.Fatalf("multiple selections: %v, want multiple subprotocols rejection", err)
		}
	})
}

// TestSubprotocolEchoEmptyTokens pins the symmetric empty-token rule:
// empty tokens on either side of the separator are ignored, so a leading
// or trailing comma neither rejects the handshake nor picks a selection.
func TestSubprotocolEchoEmptyTokens(t *testing.T) {
	t.Parallel()
	for _, echo := range []string{"a", ", a", "a,", "a, ", " , a", ",,", ", , ,"} {
		subErr := checkSubprotocolEcho([]string{"a", "b"}, echo)
		if subErr != nil {
			t.Errorf("checkSubprotocolEcho(%q) = %v, want nil (empty tokens ignored)", echo, subErr)
		}
	}
	// Two real tokens are still a multiple-selection rejection.
	subErr := checkSubprotocolEcho([]string{"a", "b"}, "a, b")
	if subErr == nil {
		t.Error("two real tokens accepted; want multiple-selection rejection")
	}
}

// TestHandshakeDuplicateSingleValueHeaders pins the RFC 6455 §4.1 rule
// that Sec-WebSocket-Version and Sec-WebSocket-Key appear exactly once:
// several header lines are a malformed handshake (400), and every
// Sec-WebSocket-Protocol line participates in the §1.9 selection.
func TestHandshakeDuplicateSingleValueHeaders(t *testing.T) {
	t.Parallel()

	// rawStatus performs a raw handshake with the given version header line
	// ("" = no line) plus an extra header line (including its CRLF), and
	// reports the HTTP status of the reply.
	rawStatus := func(t *testing.T, versionLine, extra string) int {
		t.Helper()
		up := NewUpgrader(WithCheckOrigin(acceptAnyOrigin))
		srv := httptest.NewServer(up.Handle(func(_ *http.Request, _ *Session) error { return nil }))
		t.Cleanup(srv.Close)
		host := srv.URL[len("http://"):]
		conn, err := net.Dial("tcp", host)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		req := "GET / HTTP/1.1\r\nHost: " + host + "\r\n" +
			"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
			versionLine +
			extra + "\r\n"
		_, _ = conn.Write([]byte(req))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("read handshake response: %v", err)
		}
		if resp.Body != nil {
			_ = resp.Body.Close()
		}

		return resp.StatusCode
	}

	const versionLine = "Sec-WebSocket-Version: 13\r\n"

	t.Run("duplicateVersion", func(t *testing.T) {
		t.Parallel()
		// A second Sec-WebSocket-Version line is a malformed handshake;
		// with one line the handshake still succeeds.
		if got := rawStatus(t, versionLine, versionLine); got != http.StatusBadRequest {
			t.Fatalf("duplicate version: status %d, want 400", got)
		}
		if got := rawStatus(t, versionLine, ""); got != http.StatusSwitchingProtocols {
			t.Fatalf("single version: status %d, want 101", got)
		}
	})

	t.Run("missingVersion", func(t *testing.T) {
		t.Parallel()
		// Without a Sec-WebSocket-Version line the handshake is malformed
		// (RFC 6455 §4.1: exactly one supported version).
		if got := rawStatus(t, "", ""); got != http.StatusBadRequest {
			t.Fatalf("missing version: status %d, want 400", got)
		}
	})

	t.Run("duplicateKey", func(t *testing.T) {
		t.Parallel()
		// A second Sec-WebSocket-Key line is a malformed handshake.
		if got := rawStatus(t, versionLine, "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"); got != http.StatusBadRequest {
			t.Fatalf("duplicate key: status %d, want 400", got)
		}
		if got := rawStatus(t, versionLine, ""); got != http.StatusSwitchingProtocols {
			t.Fatalf("single key: status %d, want 101", got)
		}
	})

	t.Run("protocolLinesShared", func(t *testing.T) {
		t.Parallel()
		// Two Sec-WebSocket-Protocol lines share one 1#token value space
		// (§1.9): the token on the second line is selectable too.
		up := NewUpgrader(WithCheckOrigin(acceptAnyOrigin), WithSubprotocols("superchat"))
		srv := httptest.NewServer(up.Handle(func(_ *http.Request, _ *Session) error { return nil }))
		t.Cleanup(srv.Close)
		host := srv.URL[len("http://"):]
		conn, err := net.Dial("tcp", host)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n"+
			"Upgrade: websocket\r\nConnection: Upgrade\r\n"+
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
			"Sec-WebSocket-Version: 13\r\n"+
			"Sec-WebSocket-Protocol: chat\r\n"+
			"Sec-WebSocket-Protocol: superchat\r\n\r\n", host)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("read handshake response: %v", err)
		}
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("status %d, want 101", resp.StatusCode)
		}
		if got := resp.Header.Get("Sec-WebSocket-Protocol"); got != "superchat" {
			t.Fatalf("Sec-WebSocket-Protocol = %q, want superchat (second line selectable)", got)
		}
	})
}

// TestClientDuplicate101Headers pins the client-side twin of the
// single-value rule: a 101 with two Sec-WebSocket-Accept lines fails the
// dial (the accept key is ambiguous), and every Sec-WebSocket-Protocol
// line counts against the §1.9 echo check.
func TestClientDuplicate101Headers(t *testing.T) {
	t.Parallel()

	t.Run("duplicateAccept", func(t *testing.T) {
		t.Parallel()
		// dialAgainst101 appends its own correct accept after the extra
		// headers: a wrong first accept line makes two values → fail.
		err := dialAgainst101(t, []string{"Upgrade: websocket", "Connection: Upgrade",
			"Sec-WebSocket-Accept: C2FsdCB0YW50aQ=="})
		if err == nil || !strings.Contains(err.Error(), "Sec-WebSocket-Accept values") {
			t.Fatalf("duplicate accept: %v, want duplicate-accept rejection", err)
		}
	})

	t.Run("protocolLines", func(t *testing.T) {
		t.Parallel()
		// dupProto dials a listener that answers with the two given
		// Sec-WebSocket-Protocol lines and reports the Dial outcome.
		dupProto := func(t *testing.T, line1, line2 string) error {
			t.Helper()
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			go func() {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				sum := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + wsGUID)) //nolint:gosec // RFC 6455 mandates SHA-1
				accept := base64.StdEncoding.EncodeToString(sum[:])
				var b strings.Builder
				b.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
				b.WriteString("Upgrade: websocket\r\nConnection: Upgrade\r\n")
				fmt.Fprintf(&b, "Sec-WebSocket-Protocol: %s\r\n", line1)
				fmt.Fprintf(&b, "Sec-WebSocket-Protocol: %s\r\n", line2)
				fmt.Fprintf(&b, "Sec-WebSocket-Accept: %s\r\n\r\n", accept)
				_, _ = conn.Write([]byte(b.String()))
				time.Sleep(time.Second) // hold the connection while the client verifies
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			c, dialErr := Dial(ctx, "ws://"+l.Addr().String(), WithSubprotocols("chat.v1"))
			if dialErr != nil {
				return dialErr
			}
			sayGoodbye(c, StatusNormalClosure, "")

			return nil
		}
		// Two lines selecting two tokens — even offered ones — is several
		// selections at once: the dial fails.
		err := dupProto(t, "chat.v1", "chat.v1")
		if err == nil || !strings.Contains(err.Error(), "multiple subprotocols") {
			t.Fatalf("duplicate protocol lines: %v, want multiple subprotocols rejection", err)
		}
	})
}

// TestCloseReasonDropsInvalidUTF8 pins RFC 6455 §5.5 at the local close:
// a non-UTF-8 reason never reaches the wire — the close frame carries the
// code alone — while a valid reason goes out in full.
func TestCloseReasonDropsInvalidUTF8(t *testing.T) {
	t.Parallel()
	fc := &fakeConn{}
	c := newRawConn(fc, fc, false, 1<<20, 0, 0)
	sayGoodbye(c, StatusGoingAway, "bad\xffreason")
	reply, ok := closeReply(fc)
	if !ok {
		t.Fatal("no close frame written")
	}
	if len(reply) != closeCodeBytes {
		t.Fatalf("close payload % x, want the 2-byte code only (non-UTF-8 reason dropped)", reply)
	}
	if replyCode(reply) != StatusGoingAway {
		t.Fatalf("reply code %d, want 1001", replyCode(reply))
	}
	fc = &fakeConn{}
	c = newRawConn(fc, fc, false, 1<<20, 0, 0)
	sayGoodbye(c, StatusGoingAway, "bye")
	if reply, ok := closeReply(fc); !ok || !bytes.Equal(reply[closeCodeBytes:], []byte("bye")) {
		t.Fatalf("valid reason: payload %q, want code + \"bye\"", reply)
	}
}

// TestCloseReasonLengthBoundary pins the close payload's size arithmetic:
// a reason of exactly maxCloseReason (123) bytes fits the 125-byte close
// payload (2-byte code + reason) and must not be truncated; one more byte
// truncates it back to the limit.
func TestCloseReasonLengthBoundary(t *testing.T) {
	t.Parallel()
	// A reason of exactly maxCloseReason (123) bytes fits untruncated.
	fc := &fakeConn{}
	c := newRawConn(fc, fc, false, 1<<20, 0, 0)
	_ = c.Shutdown(StatusGoingAway, strings.Repeat("a", 123))
	reply, ok := closeReply(fc)
	if !ok || len(reply) != 2+123 {
		t.Fatalf("123-byte reason: payload % x, want 125 bytes (code + reason)", reply)
	}
	if replyCode(reply) != StatusGoingAway {
		t.Fatalf("code %d, want 1001", replyCode(reply))
	}
	// 124 bytes must truncate back to the 123-byte limit.
	fc = &fakeConn{}
	c = newRawConn(fc, fc, false, 1<<20, 0, 0)
	_ = c.Shutdown(StatusGoingAway, strings.Repeat("a", 124))
	reply, ok = closeReply(fc)
	if !ok || len(reply) != 2+123 {
		t.Fatalf("124-byte reason: payload % x, want 125 bytes (truncated)", reply)
	}
}

// TestConnectionHeaderTokenList pins the RFC 6455 §4.1 token check on the
// Connection header: the value is a comma-separated list of tokens, so
// "Upgrade" anywhere in the list satisfies the check. Splitting on the
// wrong delimiter (or requiring the whole value to be the token) would
// reject a legal handshake.
func TestConnectionHeaderTokenList(t *testing.T) {
	t.Parallel()
	h := http.Header{}
	h.Add("Connection", "keep-alive, Upgrade")
	if !headerContainsToken(h, "Connection", "Upgrade") {
		t.Fatal("comma-separated Connection list: Upgrade not found")
	}
	// A value where Upgrade is only a substring of a longer token must
	// not match: the tokens are compared whole, case-insensitively.
	h2 := http.Header{}
	h2.Add("Connection", "upgrade-x")
	if headerContainsToken(h2, "Connection", "Upgrade") {
		t.Fatal("substring token: Upgrade matched where it should not")
	}
}

// TestPeerCloseReasonRequiresUTF8 pins RFC 6455 §7.1.5/§8.1 on the read
// side: a peer close frame whose reason is not valid UTF-8 fails the
// connection with 1002 — answered on the wire with a 1002, never the
// peer's code, and the raw bytes never reach the application — while a
// valid UTF-8 reason is delivered in full.
func TestPeerCloseReasonRequiresUTF8(t *testing.T) {
	t.Parallel()
	// 1000 + a lone 0xFF byte: the reason is not valid UTF-8.
	errStr, reply := runPeerClose(t, []byte{0x03, 0xe8, 0xff})
	if !strings.Contains(errStr, "non-UTF-8 reason") {
		t.Fatalf("non-UTF-8 reason: %q, want the non-UTF-8 reason failure", errStr)
	}
	if reply != StatusProtocolError {
		t.Fatalf("non-UTF-8 reason: reply %d, want 1002 (the peer's close is failed, not echoed)", reply)
	}
	// 1001 + a valid UTF-8 reason: delivered, and the close echoes 1001.
	errStr, reply = runPeerClose(t, []byte{0x03, 0xe9, 'b', 'y', 'e'})
	if reply != StatusGoingAway {
		t.Fatalf("valid reason: reply %d, want 1001", reply)
	}
	if !strings.Contains(errStr, "closed with code 1001") || !strings.Contains(errStr, "bye") {
		t.Fatalf("valid reason: %q, want code 1001 with the reason delivered", errStr)
	}
	// 1000 + a valid reason: still a clean close (io.EOF), 1000 echoed.
	errStr, reply = runPeerClose(t, []byte{0x03, 0xe8, 'd', 'o', 'n', 'e'})
	if errStr != "EOF" {
		t.Fatalf("1000 with reason: %q, want clean close (io.EOF)", errStr)
	}
	if reply != StatusNormalClosure {
		t.Fatalf("1000 with reason: reply %d, want 1000", reply)
	}
}

// TestCloseCodeUpperBoundary pins the close-code range's upper bound
// (RFC 6455 §7.4): 4999 is a usable code — a peer close carrying it is
// delivered with that code, not failed as unusable, and a local Close
// with it puts it on the wire. 5000 (above the range) is pinned by
// TestMCDCCloseCode.
func TestCloseCodeUpperBoundary(t *testing.T) {
	t.Parallel()
	// Peer close 4999: delivered, and the reply echoes 4999.
	errStr, reply := runPeerClose(t, []byte{0x13, 0x87}) // 4999
	if reply != 4999 {
		t.Fatalf("4999: reply %d, want 4999 echoed", reply)
	}
	if !strings.Contains(errStr, "closed with code 4999") {
		t.Fatalf("4999: %q, want closed with code 4999", errStr)
	}
	// Local close 4999: the code goes on the wire.
	fc := &fakeConn{}
	c := newRawConn(fc, fc, false, 1<<20, 0, 0)
	writeErr := c.Shutdown(4999, "boundary")
	if writeErr != nil {
		t.Fatalf("Shutdown(4999) = %v, want the frame written", writeErr)
	}
	if reply, ok := closeReply(fc); !ok || replyCode(reply) != 4999 {
		t.Fatalf("4999 on the wire: % x, want code 4999", reply)
	}
}

// TestRequestWithBodyRejected: RFC 6455 §4.1 — a GET with a body must be
// rejected before the protocol switch.
func TestRequestWithBodyRejected(t *testing.T) {
	up := NewUpgrader(WithCheckOrigin(acceptAnyOrigin))
	srv := httptest.NewServer(up.Handle(func(_ *http.Request, _ *Session) error {
		t.Error("handler ran despite a request body")

		return nil
	}))
	defer srv.Close()
	host := srv.URL[len("http://"):]
	conn, err := net.Dial("tcp", host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n"+
		"Upgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
		"Sec-WebSocket-Version: 13\r\nContent-Length: 3\r\n\r\nabc", host)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d, want 400 for request with body", resp.StatusCode)
	}
}

// TestMCDCUpgrade101 traces the 101-response token check in
// readHandshakeResponse: the negated headerContainsToken("Upgrade",
// "websocket") OR the negated headerContainsToken("Connection",
// "Upgrade").
func TestMCDCUpgrade101(t *testing.T) {
	t.Parallel()

	t.Run("upgrade", func(t *testing.T) {
		t.Parallel()
		// A 101 without "Upgrade: websocket" is rejected; with both
		// upgrade tokens it is accepted.
		err := dialAgainst101(t, []string{"Connection: Upgrade"})
		if err == nil || !strings.Contains(err.Error(), "missing the upgrade headers") {
			t.Fatalf("no Upgrade header: %v, want missing the upgrade headers", err)
		}
		err = dialAgainst101(t, []string{"Upgrade: websocket", "Connection: Upgrade"})
		if err != nil {
			t.Fatalf("both upgrade tokens: %v, want success", err)
		}
	})

	t.Run("connection", func(t *testing.T) {
		t.Parallel()
		// A 101 without "Connection: Upgrade" is rejected; with both
		// upgrade tokens it is accepted.
		err := dialAgainst101(t, []string{"Upgrade: websocket"})
		if err == nil || !strings.Contains(err.Error(), "missing the upgrade headers") {
			t.Fatalf("no Connection header: %v, want missing the upgrade headers", err)
		}
		err = dialAgainst101(t, []string{"Upgrade: websocket", "Connection: Upgrade"})
		if err != nil {
			t.Fatalf("both upgrade tokens: %v, want success", err)
		}
	})
}

// TestMCDCSubprotocol traces
// "r <= 0x20 || r >= 0x7f || strings.ContainsRune(subprotocolSeparators, r)"
// in validSubprotocol.
func TestMCDCSubprotocol(t *testing.T) {
	t.Parallel()

	t.Run("low", func(t *testing.T) {
		t.Parallel()
		// A control character is rejected; a printable token is accepted
		// (same otherwise).
		if validSubprotocol("\x01") {
			t.Fatal(`"\x01" accepted, want rejected`)
		}
		if !validSubprotocol("a") {
			t.Fatal(`"a" rejected, want accepted`)
		}
	})

	t.Run("high", func(t *testing.T) {
		t.Parallel()
		// DEL (0x7f) is rejected; a printable token is accepted.
		if validSubprotocol("\x7f") {
			t.Fatal(`"\x7f" accepted, want rejected`)
		}
		if !validSubprotocol("a") {
			t.Fatal(`"a" rejected, want accepted`)
		}
	})

	t.Run("quote", func(t *testing.T) {
		t.Parallel()
		// A double quote (a separator) is rejected; a printable token
		// is accepted.
		if validSubprotocol("\"") {
			t.Fatal(`"\"" accepted, want rejected`)
		}
		if !validSubprotocol("a") {
			t.Fatal(`"a" rejected, want accepted`)
		}
	})

	t.Run("dial", func(t *testing.T) {
		t.Parallel()
		// An invalid subprotocol fails the Dial before anything is sent.
		srv := echoServer(t)
		host := "ws" + strings.TrimPrefix(srv.URL, "http")
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := Dial(ctx, host, WithSubprotocols("bad\r\nX-Inject: 1"))
		if err == nil || !strings.Contains(err.Error(), "invalid subprotocol") {
			t.Fatalf("injection subprotocol: %v, want invalid subprotocol", err)
		}
		_, err = Dial(ctx, host, WithSubprotocols("vnc1"))
		if err != nil {
			t.Fatalf("valid subprotocol: %v, want success", err)
		}
	})
}

// TestSubprotocolSeparators pins the RFC 2616 separator rejection in
// validSubprotocol (RFC 6455 §1.9: 1#token): each separator in a token is
// rejected; printable non-separators are accepted.
func TestSubprotocolSeparators(t *testing.T) {
	t.Parallel()

	for _, s := range []string{"a;b", "a=b", "a,b", "a:b", "a/b", `a\b`,
		"a(b", "a[b", "a?b", "a@b", "a<b", "a>b", "a{b", "a}b", "a\"b"} {
		if validSubprotocol(s) {
			t.Fatalf("%q accepted, want rejected", s)
		}
	}
	for _, s := range []string{"vnc1", "chat-v2", "a_b", "chat.v2"} {
		if !validSubprotocol(s) {
			t.Fatalf("%q rejected, want accepted", s)
		}
	}
}

// dialAgainst101 listens once, answers any handshake with a 101 that
// carries exactly the given extra headers (plus the correct
// Sec-WebSocket-Accept), and reports the Dial outcome.
func dialAgainst101(t *testing.T, headers []string) error {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		sum := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + wsGUID)) //nolint:gosec // RFC 6455 mandates SHA-1
		accept := base64.StdEncoding.EncodeToString(sum[:])
		var b strings.Builder
		b.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
		for _, h := range headers {
			b.WriteString(h + "\r\n")
		}
		fmt.Fprintf(&b, "Sec-WebSocket-Accept: %s\r\n\r\n", accept)
		_, _ = conn.Write([]byte(b.String()))
		time.Sleep(time.Second) // hold the connection while the client verifies
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, dialErr := Dial(ctx, "ws://"+l.Addr().String())
	if dialErr != nil {
		return dialErr
	}
	sayGoodbye(c, StatusNormalClosure, "")

	return nil
}

// TestClientRejectsLineBreakHeader: a header value containing CR or LF
// would inject request lines; reject it instead.
func TestClientRejectsLineBreakHeader(t *testing.T) {
	srv := echoServer(t)
	host := "ws" + strings.TrimPrefix(srv.URL, "http")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := Dial(ctx, host, WithHeader("X-Test", "a\nb"))
	if err == nil || !strings.Contains(err.Error(), "line break") {
		t.Fatalf("line-break header: %v, want line break rejection", err)
	}
	// The same injection via the header key: canonicalization does not
	// strip CR/LF from keys, so the key must be checked too.
	_, err = Dial(ctx, host, WithHeader("X-Test\r\nX-Inject: 1", "v"))
	if err == nil || !strings.Contains(err.Error(), "line break") {
		t.Fatalf("line-break header key: %v, want line break rejection", err)
	}
}

// TestClientRejectsNonPrintableHeader pins the stricter half of the
// request-header validation: an empty header name, a name containing a
// control or DEL byte, or a value containing a control byte — all refused
// before the wire, without the line-break-shaped error the CR/LF check
// carries.
func TestClientRejectsNonPrintableHeader(t *testing.T) {
	t.Parallel()

	t.Run("empty name", func(t *testing.T) {
		t.Parallel()
		fc := &fakeConn{}
		headers := http.Header{}
		headers.Set("", "v")
		_, err := writeHandshakeRequest(fc, "/ws", "example.com", nil, true, headers)
		if err == nil || !strings.Contains(err.Error(), "empty header name") {
			t.Fatalf("empty name: %v, want an empty-name rejection", err)
		}
	})
	t.Run("control byte in name", func(t *testing.T) {
		t.Parallel()
		fc := &fakeConn{}
		headers := http.Header{}
		headers.Set("X-Test\x07", "v")
		_, err := writeHandshakeRequest(fc, "/ws", "example.com", nil, true, headers)
		if err == nil || !strings.Contains(err.Error(), "non-printable") {
			t.Fatalf("control byte in name: %v, want a non-printable-name rejection", err)
		}
	})
	t.Run("DEL in value", func(t *testing.T) {
		t.Parallel()
		fc := &fakeConn{}
		headers := http.Header{}
		headers.Set("X-Test", "a\x7fb")
		_, err := writeHandshakeRequest(fc, "/ws", "example.com", nil, true, headers)
		if err == nil || !strings.Contains(err.Error(), "non-printable") {
			t.Fatalf("DEL in value: %v, want a non-printable-value rejection", err)
		}
	})
	t.Run("space in value is legal", func(t *testing.T) {
		t.Parallel()
		fc := &fakeConn{}
		headers := http.Header{}
		headers.Set("X-Test", "a b c")
		_, err := writeHandshakeRequest(fc, "/ws", "example.com", nil, true, headers)
		if err != nil {
			t.Fatalf("printable value with a space: %v, want success", err)
		}
		if !bytes.Contains(fc.written, []byte("X-Test: a b c\r\n")) {
			t.Fatalf("request = %q, want the value emitted verbatim", fc.written)
		}
	})
}

// rawUpgrade performs a raw client handshake against the given upgrader
// and returns the HTTP response Upgrade produced (101 with the negotiated
// headers, or the rejection status).
func rawUpgrade(t *testing.T, up *Upgrader) *http.Response {
	t.Helper()
	srv := httptest.NewServer(up.Handle(func(_ *http.Request, _ *Session) error {
		return nil
	}))
	defer srv.Close()
	host := srv.URL[len("http://"):]
	conn, err := net.Dial("tcp", host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n"+
		"Upgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
		"Sec-WebSocket-Version: 13\r\n"+
		"Sec-WebSocket-Protocol: chat\r\n\r\n", host)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}

	return resp
}

// TestServerSubprotocolValidation pins the guard on the server's
// advertised subprotocols: a token that is not a valid token (RFC 2616) —
// one that would corrupt the Sec-WebSocket-Protocol header of the 101 —
// fails the handshake with 400 instead of being echoed onto the wire.
// A valid advertised list still negotiates as before.
func TestServerSubprotocolValidation(t *testing.T) {
	t.Parallel()
	t.Run("invalid token fails the handshake", func(t *testing.T) {
		t.Parallel()
		up := NewUpgrader(WithCheckOrigin(acceptAnyOrigin), WithSubprotocols("chat,chat2"))
		resp := rawUpgrade(t, up)
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status %d, want 400 for an invalid advertised subprotocol", resp.StatusCode)
		}
	})
	t.Run("empty token fails the handshake", func(t *testing.T) {
		t.Parallel()
		// An empty advertised token is not a token (RFC 2616) either: it
		// must not be echoed onto the wire.
		up := NewUpgrader(WithCheckOrigin(acceptAnyOrigin), WithSubprotocols(""))
		resp := rawUpgrade(t, up)
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status %d, want 400 for an empty advertised subprotocol", resp.StatusCode)
		}
	})
	t.Run("valid tokens still negotiate", func(t *testing.T) {
		t.Parallel()
		up := NewUpgrader(WithCheckOrigin(acceptAnyOrigin), WithSubprotocols("chat", "other"))
		resp := rawUpgrade(t, up)
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("status %d, want 101", resp.StatusCode)
		}
		if got := resp.Header.Get("Sec-WebSocket-Protocol"); got != "chat" {
			t.Fatalf("Sec-WebSocket-Protocol = %q, want chat", got)
		}
	})
}

// TestReservedExtensionHeaderSkipped pins the reserved-header guard on the
// client's opening request: a user-supplied Sec-WebSocket-Extension header
// (either spelling) must not be written in addition to the package's own
// permessage-deflate offer.
func TestReservedExtensionHeaderSkipped(t *testing.T) {
	t.Parallel()
	fc := &fakeConn{}
	headers := http.Header{}
	headers.Set("Sec-WebSocket-Extensions", "permessage-deflate")
	headers.Set(extHeaderSingular, "x-legacy")
	_, err := writeHandshakeRequest(fc, "/ws", "example.com:80", nil, true, headers)
	if err != nil {
		t.Fatalf("writeHandshakeRequest: %v", err)
	}
	req := fc.written
	if n := bytes.Count(req, []byte("Sec-WebSocket-Extensions:")); n != 1 {
		t.Fatalf("opening request carries %d Sec-WebSocket-Extensions lines, want exactly one:\n%s",
			n, req)
	}
	if n := bytes.Count(req, []byte("Sec-WebSocket-Extension:\r\n")); n != 0 {
		t.Fatalf("opening request carries %d singular Sec-WebSocket-Extension lines, want none:\n%s",
			n, req)
	}
}

// echoServer runs an echo session over the package's own upgrader and
// client, with origin checking disabled.
func echoServer(t *testing.T) *httptest.Server {
	t.Helper()
	up := NewUpgrader(WithCheckOrigin(acceptAnyOrigin))
	srv := httptest.NewServer(up.Handle(func(_ *http.Request, c *Session) error {
		for {
			op, data, err := c.ReadMessage()
			if err != nil {
				if errors.Is(err, io.EOF) {
					return nil
				}

				return err
			}
			err = c.WriteMessage(op, data)
			if err != nil {
				return err
			}
		}
	}))
	t.Cleanup(srv.Close)

	return srv
}

// TestAbruptEndResolves1006AtEveryTruncationPoint pins RFC 6455 §7.1.5: a
// connection that ends without receiving a Close frame closed abnormally,
// whatever the shape of the end. The peer's bytes can stop at a read boundary
// (io.EOF) or part-way through a header, a length field, or a payload
// (io.ErrUnexpectedEOF from io.ReadFull), and the mid-frame shapes are what a
// dropped network actually produces — reporting only the boundary shape as
// status 1006 left the common drop as a bare I/O error with no close code.
func TestAbruptEndResolves1006AtEveryTruncationPoint(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		wire     []byte
		isClient bool
	}{
		{"no-bytes-at-all", nil, true},
		{"mid-header", []byte{0x81}, true},
		{"header-only", []byte{0x81, 0x05}, true},
		{"mid-payload", []byte{0x81, 0x05, 'h', 'i'}, true},
		// The masked shapes need isClient=false: a masked frame is illegal
		// from a server, and that check fires at the header, before the
		// truncation inside the mask key or the extended length is reached.
		{"mid-mask-key", []byte{0x81, 0x85, 0x37, 0xfa}, false},
		{"mid-extended-length", []byte{0x81, 0xff, 0, 0, 0, 0}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, err := newTestConn(tc.wire, tc.isClient).ReadMessage()
			if err == nil {
				t.Fatal("ReadMessage() = nil, want the abnormal-close terminal")
			}
			if errors.Is(err, io.EOF) {
				t.Fatalf("ReadMessage() = %v: an abrupt end must never read as the clean-close signal", err)
			}
			code, _, ok := CloseCode(err)
			if !ok || code != StatusAbnormalClosure {
				t.Fatalf("CloseCode(%v) = (%d, %v), want (%d, true): §7.1.5 makes every end "+
					"without a Close frame an abnormal closure", err, code, ok, StatusAbnormalClosure)
			}
		})
	}
}

// TestDefaultCheckOriginNormalization pins the normalization in the default
// origin check: host is case-insensitive, an explicit default port on either
// side is the same as the omitted port, and an unparseable or path-bearing
// Origin — or the opaque "null" — is rejected, while a real non-default
// port difference is still rejected.
func TestDefaultCheckOriginNormalization(t *testing.T) {
	t.Parallel()

	mk := func(origin, host string, withTLS bool) *http.Request {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "http://example.com/ws", nil)
		r.Host = host
		if withTLS {
			r.TLS = &tls.ConnectionState{}
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		return r
	}

	t.Run("case-insensitive host", func(t *testing.T) {
		t.Parallel()
		if !defaultCheckOrigin(mk("https://EXAMPLE.com", "example.com", true)) {
			t.Error("uppercase host in origin rejected; want accepted")
		}
	})
	t.Run("default port on the origin", func(t *testing.T) {
		t.Parallel()
		if !defaultCheckOrigin(mk("https://example.com:443", "example.com", true)) {
			t.Error("origin with explicit default port rejected; want accepted")
		}
	})
	t.Run("default port on the request", func(t *testing.T) {
		t.Parallel()
		if !defaultCheckOrigin(mk("https://example.com", "example.com:443", true)) {
			t.Error("request with explicit default port rejected; want accepted")
		}
	})
	t.Run("non-default port difference is rejected", func(t *testing.T) {
		t.Parallel()
		if defaultCheckOrigin(mk("https://example.com:8443", "example.com", true)) {
			t.Error("origin on a different port accepted; want rejected")
		}
	})
	t.Run("http default port", func(t *testing.T) {
		t.Parallel()
		if !defaultCheckOrigin(mk("http://example.com:80", "example.com", false)) {
			t.Error("http origin with explicit default port rejected; want accepted")
		}
	})
	t.Run("opaque null", func(t *testing.T) {
		t.Parallel()
		if defaultCheckOrigin(mk("null", "example.com", true)) {
			t.Error("null origin accepted; want rejected")
		}
	})
	t.Run("path", func(t *testing.T) {
		t.Parallel()
		// Path present: rejected. No path: accepted — cond0 flips.
		if defaultCheckOrigin(mk("https://example.com/evil", "example.com", true)) {
			t.Error("origin with a path accepted; want rejected")
		}
		if !defaultCheckOrigin(mk("https://example.com", "example.com", true)) {
			t.Error("bare origin rejected; want accepted")
		}
	})
	t.Run("query", func(t *testing.T) {
		t.Parallel()
		// Query present: rejected. No query: accepted — cond1 flips.
		if defaultCheckOrigin(mk("https://example.com?x=1", "example.com", true)) {
			t.Error("origin with a query accepted; want rejected")
		}
		if !defaultCheckOrigin(mk("https://example.com", "example.com", true)) {
			t.Error("bare origin rejected; want accepted")
		}
	})
	t.Run("fragment", func(t *testing.T) {
		t.Parallel()
		// Fragment present: rejected. No fragment: accepted — cond2 flips.
		if defaultCheckOrigin(mk("https://example.com#frag", "example.com", true)) {
			t.Error("origin with a fragment accepted; want rejected")
		}
		if !defaultCheckOrigin(mk("https://example.com", "example.com", true)) {
			t.Error("bare origin rejected; want accepted")
		}
	})
	t.Run("trailing slash", func(t *testing.T) {
		t.Parallel()
		if defaultCheckOrigin(mk("https://example.com/", "example.com", true)) {
			t.Error("origin with a trailing slash accepted; want rejected")
		}
	})
	t.Run("different scheme", func(t *testing.T) {
		t.Parallel()
		if defaultCheckOrigin(mk("http://example.com", "example.com", true)) {
			t.Error("http origin against a TLS request accepted; want rejected")
		}
	})
	t.Run("suffix bypass", func(t *testing.T) {
		t.Parallel()
		if defaultCheckOrigin(mk("https://example.com.evil.example", "example.com", true)) {
			t.Error("suffix-bypass origin accepted; want rejected")
		}
	})
	t.Run("no origin header", func(t *testing.T) {
		t.Parallel()
		if !defaultCheckOrigin(mk("", "example.com", true)) {
			t.Error("no-Origin request rejected; want allowed")
		}
	})
}

// TestNilCheckOriginRepairedToDefault pins the origin-gate nil guard
// (sanitizeLimits + checkPolicy): passing nil to WithCheckOrigin must not
// panic and must never silently disable the one policy the library
// itself enforces — the default check applies instead.
func TestNilCheckOriginRepairedToDefault(t *testing.T) {
	t.Parallel()

	// The option path: sanitizeLimits repairs the nil to the default.
	up := NewUpgrader(WithCheckOrigin(nil))
	if up.checkOrigin == nil {
		t.Fatal("NewUpgrader(WithCheckOrigin(nil)) kept a nil origin check; want the default")
	}

	// The zero-value path: unsupported, but it must degrade to the default
	// policy — never panic, never allow every origin.
	var zero Upgrader
	req := httptest.NewRequest(http.MethodGet, "http://example.com/ws", nil)
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	err := zero.checkPolicy(rec, req)
	if err == nil {
		t.Fatal("zero-value Upgrader accepted a foreign origin; want the default gate")
	}
	if err.Status != http.StatusForbidden {
		t.Fatalf("rejection = %+v, want 403", err)
	}

	// And an origin-free request passes the default gate.
	req2 := httptest.NewRequest(http.MethodGet, "http://example.com/ws", nil)
	err = zero.checkPolicy(httptest.NewRecorder(), req2)
	if err != nil {
		t.Fatalf("no-Origin request rejected by the default gate: %v", err)
	}
}
