package ws

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestWithDialerOption pins the option's plumbing: the dial function lands
// in the config, and the server side ignores it (an upgrader's transport is
// the hijacked connection, never a dialer).
func TestWithDialerOption(t *testing.T) {
	t.Parallel()
	// The recorded dial function is the one the option carried: invoking it
	// yields its sentinel error.
	dialErrSentinel := errors.New("marked")
	dial := func(context.Context, *url.URL) (net.Conn, error) {
		return nil, dialErrSentinel
	}
	cfg := &Config{}
	WithDialer(dial)(cfg)
	if cfg.dialer == nil {
		t.Fatal("WithDialer did not record the dial function")
	}
	_, dialErr := cfg.dialer(context.Background(), nil)
	if dialErr == nil || !errors.Is(dialErr, dialErrSentinel) {
		t.Fatal("WithDialer recorded the wrong dial function")
	}
	NewUpgrader(WithDialer(dial)) // the server side must ignore it

	// The option is symmetric in name only: applying it on the server
	// leaves the server options untouched.
	serverCfg := &Config{CheckOrigin: defaultCheckOrigin}
	WithDialer(dial)(serverCfg)
	if serverCfg.CheckOrigin == nil {
		t.Fatal("WithDialer disturbed the server options")
	}
}

// TestDialWithCustomDialer pins WithDialer end to end: the dialer receives
// the parsed URL, and its connection is used for the handshake as-is — no
// TLS is applied by the library, even for a wss:// URL, so the app owns the
// transport policy.
func TestDialWithCustomDialer(t *testing.T) {
	t.Parallel()
	up := NewUpgrader()
	mux := http.NewServeMux()
	mux.Handle("/ws", up.Handle(func(_ *http.Request, c *Session) error {
		op, data, err := c.ReadMessage()
		if err != nil {
			return err
		}

		return c.WriteMessage(op, data)
	}))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	var gotURL *url.URL
	c, err := Dial(context.Background(), "wss://"+srv.Listener.Addr().String()+"/ws",
		WithDialer(func(_ context.Context, u *url.URL) (net.Conn, error) {
			gotURL = u

			return net.Dial("tcp", u.Host) // no TLS: the app owns the transport
		}))
	if err != nil {
		t.Fatalf("dial with custom dialer: %v", err)
	}
	defer sayGoodbye(c, StatusNormalClosure, "")
	if gotURL == nil || gotURL.Scheme != "wss" || gotURL.Path != "/ws" {
		t.Fatalf("dialer saw %v, want the parsed wss URL with path /ws", gotURL)
	}
	writeErr := c.WriteText("hi")
	if writeErr != nil {
		t.Fatalf("write: %v", writeErr)
	}
	op, data, readErr := c.ReadMessage()
	if readErr != nil || op != OpText || string(data) != "hi" {
		t.Fatalf("round trip = (%d, %q, %v), want the echo", op, data, readErr)
	}
}

// TestDialerFailure pins the error path: a dialer failure fails the dial
// with the dialer's error.
func TestDialerFailure(t *testing.T) {
	t.Parallel()
	want := netError{msg: "proxy down"}
	_, err := Dial(context.Background(), "ws://example.com/ws",
		WithDialer(func(context.Context, *url.URL) (net.Conn, error) {
			return nil, want
		}))
	if err == nil || !errors.Is(err, want) {
		t.Fatalf("dial error = %v, want the dialer's error", err)
	}
}

type netError struct{ msg string }

func (e netError) Error() string { return e.msg }

// TestDialTarget pins the URL → dial-target resolution: a plain host gets
// the scheme's default port, an explicit port is preserved, and a
// bracketed IPv6 literal without a port gets the default port too — the
// literal carries colons, so port detection must go through url.URL.Port,
// not a colon search.
func TestDialTarget(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw      string
		wantHost string
		wantTLS  bool
	}{
		{"ws://example.com/path?x=1", "example.com:80", false},
		{"wss://example.com/", "example.com:443", true},
		{"ws://example.com:8443/x", "example.com:8443", false},
		{"ws://127.0.0.1/ws", "127.0.0.1:80", false},
		{"ws://[::1]/ws", "[::1]:80", false},
		{"wss://[::1]/ws", "[::1]:443", true},
		{"ws://[2001:db8::1]:9000/ws", "[2001:db8::1]:9000", false},
	}
	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			t.Parallel()
			host, _, isTLS, _, err := dialTarget(tc.raw)
			if err != nil {
				t.Fatalf("dialTarget(%q) error = %v", tc.raw, err)
			}
			if host != tc.wantHost || isTLS != tc.wantTLS {
				t.Fatalf("dialTarget(%q) = (%q, %v), want (%q, %v)",
					tc.raw, host, isTLS, tc.wantHost, tc.wantTLS)
			}
		})
	}
}

// TestClientHostHeaderMatchesURLAuthority pins the authority the client
// sends in the handshake request: the Host header carries the URL's
// authority — never the dial target with the scheme's default port
// filled in — so a port-less URL sends "Host: example.com", not
// "Host: example.com:80" (legal HTTP/1.1, but not what browsers send and
// not friendly to strict virtual-host matching). Driven end to end
// against a raw listener: the handshake can never succeed (the server
// never answers), so the assertion is on the bytes the client writes.
func TestClientHostHeaderMatchesURLAuthority(t *testing.T) {
	t.Parallel()

	// captureServer starts a raw listener and a goroutine that reads the
	// request the client writes (the handshake never completes — the server
	// never answers — so the assertion is always on the request bytes).
	captureServer := func(t *testing.T) (listener net.Listener, addr string, request chan string) {
		t.Helper()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		request = make(chan string, 1)
		go func() {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()
			buf := make([]byte, 8<<10)
			n, _ := conn.Read(buf)
			request <- string(buf[:n])
		}()
		return listener, listener.Addr().String(), request
	}

	t.Run("port-less URL", func(t *testing.T) {
		t.Parallel()
		_, addr, request := captureServer(t)
		// The URL carries no port; the dial target is filled in from the
		// scheme, and the dialer ignores the URL entirely (the same shape
		// the WithDialer option documents), so only the Host header
		// exercises the default-port-elision path.
		dialer := func(_ context.Context, _ *url.URL) (net.Conn, error) {
			return net.Dial("tcp", addr)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = Dial(ctx, "ws://127.0.0.1/ws", WithDialer(dialer))
		req := <-request
		if !strings.Contains(req, "Host: 127.0.0.1\r\n") {
			t.Fatalf("request = %q, want Host: 127.0.0.1 (no default port)", req)
		}
	})
	t.Run("explicit port", func(t *testing.T) {
		t.Parallel()
		_, addr, request := captureServer(t)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = Dial(ctx, "ws://"+addr+"/ws")
		req := <-request
		if !strings.Contains(req, "Host: "+addr+"\r\n") {
			t.Fatalf("request = %q, want Host: %s (explicit port preserved)", req, addr)
		}
	})
}

// TestDialDefaultWSS pins the default wss:// transport: Dial with the default
// transport must perform a real TLS handshake — reaching certificate-chain
// verification against the system root store — not abort before the
// handshake because the TLS config has no ServerName. A self-signed httptest
// server therefore fails as unknown authority, which proves the handshake got
// as far as verifying the certificate chain (and hence that the dial host's
// hostname was supplied as the ServerName). That is a different, expected
// failure from the pre-fix "either ServerName or InsecureSkipVerify must be
// specified" error that aborted every wss dial.
func TestDialDefaultWSS(t *testing.T) {
	up := NewUpgrader()
	srv := httptest.NewTLSServer(up.Handle(func(_ *http.Request, c *Session) error {
		return c.WriteText("pong")
	}))
	defer srv.Close()

	_, err := Dial(context.Background(), "wss"+srv.URL[len("https"):])
	if err == nil {
		t.Fatal("default wss dial succeeded, but the test CA is not system-trusted")
	}
	var uae x509.UnknownAuthorityError
	if !errors.As(err, &uae) {
		t.Fatalf("default wss dial error = %v; want *x509.UnknownAuthorityError (reached cert verification)", err)
	}
}

// containsCRLFCRLF reports whether buf contains the end of an HTTP head.
func containsCRLFCRLF(buf []byte) bool {
	for i := 0; i+3 < len(buf); i++ {
		if buf[i] == '\r' && buf[i+1] == '\n' && buf[i+2] == '\r' && buf[i+3] == '\n' {
			return true
		}
	}

	return false
}

// TestDialCancellationInterruptsHandshake: cancelling the establishment
// context while the 101 response is pending must unblock Dial; it may not
// wait for the (deadline-free) transport to die on its own.
func TestDialCancellationInterruptsHandshake(t *testing.T) {
	t.Parallel()
	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := Dial(ctx, "ws://cancel.example.local/ws", WithDialer(
			func(context.Context, *url.URL) (net.Conn, error) { return clientConn, nil }))
		done <- err
	}()
	// Wait for the request to arrive at the peer.
	buf := make([]byte, 4096)
	for !containsCRLFCRLF(buf) {
		n, err := serverConn.Read(buf)
		if err != nil {
			t.Fatalf("peer read of the handshake request: %v", err)
		}
		if n == 0 {
			t.Fatal("peer read returned zero")
		}
		buf = buf[:n]
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Dial did not return within 2s of context cancellation while the response was pending")
	}
}
