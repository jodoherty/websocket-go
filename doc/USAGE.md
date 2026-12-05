# websocket — usage guide

User-facing documentation for the `ws` package. (Moved from `README.md`,
which is reserved for the project owner's hand-written editing.)

A WebSocket (RFC 6455) implementation for Go, stdlib only, designed to slot
into `net/http` — `http.ServeMux`, `http.Handler`, `http.HandlerFunc` —
rather than replace it.

**Requirements:** Go 1.25.0 or newer as a module (the `go.mod` floor; the
test suite uses `testing/synctest`, new in 1.25), or Go 1.24.0 or newer if
you vendor `ws/ws.go` by copying it into an existing project — the
implementation file itself only needs `strings.SplitSeq` (new in 1.24). The
stdlib-only *import* invariant holds on any Go; the language floor is what
it is.

## Design

**The websocket is the second half of an ordinary HTTP request.**

1. **Compose, don't replace.** `ws.Upgrade(w, r)` converts a request to a
   connection; `ws.Handle(fn)` turns a message handler into an
   `http.Handler`. Anything the stdlib ecosystem does with `http.Handler`
   (routing, middleware, logging, timeouts) works unchanged.

2. **Authentication is middleware.** Bearer tokens, sessions, rate
   limiting, and mTLS run in plain HTTP code before the upgrade. The
   result rides on the request context into the message handler, and
   client certificates are read from `r.TLS.PeerCertificates`.

3. **No callbacks, no pump goroutine.** The goroutine that calls
   `Session.ReadMessage` *is* the connection's goroutine. A session is:

   ```go
   mux.Handle("/ws/chat", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
       user, err := authenticate(w, r)      // may 401
       if err != nil {
           return
       }
       r = withUser(r, user)                // the principal rides on the request context
       c, err := up.Upgrade(w, r)
       if err != nil {
           return                            // 4xx/5xx already written
       }
       defer c.Close()

       for {
           op, data, err := c.ReadMessage()
           if errors.Is(err, io.EOF) {        // normal close (1000)
               break
           }
           if err != nil {                    // abnormal end or close code
               code, reason, _ := ws.CloseCode(err)
               log.Printf("session ended: code=%d reason=%q err=%v", code, reason, err)
               break
           }
           if werr := c.WriteMessage(op, data); werr != nil {
               // The transport write failed, so the connection is
               // already marked dead with the error recorded — log the
               // reason and let the loop (and the deferred Close) exit.
               log.Printf("session write failed: %v", werr)
               break
           }
       }
       // connection is gone; deferred cleanups run now
   }))
   ```

   or, for the simple cases, just `mux.Handle("/ws/echo", ws.Handle(fn))`.

4. **Close detection, one return.** Every way a connection dies — close
   frame, transport error, keepalive timeout, local `Close()` — funnels into
   the same `ReadMessage` return:

   - normal closure (1000, either direction) or a statusless close frame →
     `(0, nil, io.EOF)` — the clean end; check it with
     `errors.Is(err, io.EOF)`
   - any other close code (including 1001 "going away") → `*ws.CloseError`
     with code and reason
   - frame-level protocol violation (masking, reserved-bit misuse,
     malformed or oversized frame, unknown opcode) → `*ws.CloseError` code
     1002; the peer gets the matching 1002 close frame before the
     transport is torn down (RFC 6455 §7.1.7). Errors found while a
     message is being assembled (fragmentation, size, UTF-8, decompression)
     end the connection the same way but without a close frame
   - resets, timeouts → the error, directly or wrapped

   A local `Close()` is one of those ends, and it reads as `io.EOF` —
   the same shape as a peer's clean close. To tell the two apart,
   check the error: a locally torn-down connection returns
   `ErrLocalClose` (which wraps `io.EOF`, so `errors.Is(err, io.EOF)`
   still matches), while a peer-initiated clean close returns `io.EOF`
   itself — `errors.Is(err, ErrLocalClose)` is false. The peer, unlike
   the local side, is told the abrupt teardown (1006, §7.1.5).

   The keepalive (default 60 s window) detects silently dead peers (crash,
   power loss, NAT expiry): a connection silent for one window is probed
   with a ping sent inline in the read path, and is considered dead if it is
   still silent after a second window. A pong — or any frame — from the
   peer resets the clock, so an idle-but-alive connection is kept alive.
   No background goroutines; `WithIdleTimeout(0)` disables it.

5. **Concurrency rules, minimal.**
   - `WriteMessage` / `Close`: safe from any goroutine (on `Session` and on
     `RawConn`, including `WriteFrame` and `Pong`).
   - `ReadMessage` (`Session`) / `ReadEvent` (`RawConn`): owned by the
     pumping goroutine; never two at once, and never mixed on one
     connection.
   - Sequential read calls need no synchronization between them —
     it's one goroutine.
   - Writes are bounded by a per-connection write timeout (default 30 s),
     so a blackholed transport cannot hold the write mutex forever and
     wedge `Close`; `Closed()` gives a background writer a race-free
     signal to stop. `WithWriteTimeout(0)` restores unbounded writes.
   - A transport-level write failure closes the connection with the
     error recorded — the same verdict the read path gives a failed pong
     or keepalive probe. The write timeout therefore bounds the
     connection, not just one write; validation rejections (bad opcode,
     oversize, non-UTF-8) do not.

6. **One allocation per message.** The frame codec keeps its per-frame
   buffers (header, mask key, masked copy) as per-connection scratch, so the
   steady-state cost of a message is exactly one heap allocation — the
   payload `ReadMessage` returns, which the caller owns. Writes allocate
   nothing. This is pinned by the allocation-budget tests, not just
   benchmarked.

## Two faces

The session is the default view, and everything above describes it. The
same protocol core is also available raw, for applications that implement a
protocol *on* WebSockets and want to drive the control traffic themselves:

- **Everything is an event.** `RawConn.ReadEvent` delivers each data message
  with its op-type, each ping, each pong, and the peer's close as an
  `OpClose` event carrying the resolved code and reason — then the
  terminal error. There is no auto-pong: the application answers with
  `Pong`. `WithPongHandler` does not exist for raw.
- **Writes can fragment.** `WriteFrame(op, payload, more)` sends one frame;
  `more=true` starts or continues a multi-frame message (RFC 6455 §5.4),
  which no session method can express.
- **Compliance below, policy above.** The raw face still enforces what the
  RFC requires — masking, the close-code table, UTF-8, the size limit,
  reassembly, the mandatory 1002 on protocol violation — because that
  lives in the core. What it drops is the session's policy: auto-pong, the
  pong handler, the close-to-terminal-error mapping, and keepalive probes
  (`DialRaw` sends none unless `WithIdleTimeout` is set).

The entry points are symmetric: `Dial` → `*Session`, `DialRaw` → `*RawConn`;
server-side `Upgrade`/`Handle` produce a session, `UpgradeRaw`/`HandleRaw`
the raw connection. A session never exposes its raw connection — two read
loops over one transport would race.

## Transports

The protocol core is transport-agnostic; only the handshake surface changes.

- **HTTP/1.1** — the classic `Upgrade` request, the default and the only path
  on toolchains whose HTTP/2 server does not route extended CONNECT.
- **HTTP/2** — the handshake rides an *extended CONNECT* (RFC 8441 / RFC 9220).
  `Upgrader.Upgrade` detects it from the request method and the `:protocol`
  pseudo-header, opens the tunnel with full-duplex I/O, and answers with a 200
  whose body is the frame stream. An `x/net/http2` or standard-library handler
  needs no changes: when the HTTP/2 server routes extended CONNECT the CONNECT
  branch is simply taken; otherwise it is inert and clients use the HTTP/1.1
  upgrade.
- **HTTP/3** — also an extended CONNECT (RFC 9220), but the HTTP/3 stack is not
  in the standard library. With an external stack such as `quic-go` the
  application runs the handshake itself and uses `Upgrader.SessionOnStream`
  over the open stream (below).

Because the frame loop reads `request.Body` and writes the response body, the
server has no per-stream deadline to set over an extended CONNECT — and this
package refuses to pretend otherwise. The deadline options are either
enforced or absent, never silently inert:

- `WithIdleTimeout` / `WithWriteTimeout` nonzero + extended CONNECT → the
  upgrade is refused with a **501** before the tunnel opens.
- `SessionOnStream` over a stream that cannot enforce the options →
  `ws.ErrNoDeadlineSupport`.

To serve a deadline-less stream, set both options to `0` and bound liveness
in the transport's own idle timeout instead; `EffectiveIdleTimeout()` and
`EffectiveWriteTimeout()` on a live session report the windows it actually
enforces (zero on such a stream). A stream that *can* enforce deadlines —
a `net.Conn`, or any stream implementing the small `ws.DeadlineStream`
interface — keeps its deadlines in force: `SessionOnStream` adapts
address-less deadline streams so the options bind there too.

`Upgrader.SessionOnStream(stream, subprotocol, extension)` builds a session
over a stream the library does not itself drive: the application has already
run the extended-CONNECT handshake on it and hands the open, bidirectional
stream over. It returns `(*Session, error)`. A stream that also reports an
address and deadlines (a `net.Conn`) is used directly; a stream implementing
`ws.DeadlineStream` without addresses is adapted so its deadlines pass
through; a bare stream reports a nil address and no-op deadlines, so the
deadline options must be zero over it.

## Usage: good and bad

These are the design properties that stay true no matter how carefully the
rest of the application is written, shown as paired examples.

### Every write error is a signal, not a nuisance

A write succeeding does not prove the peer is alive: a stalled transport
(peer stopped reading, NAT entry expired, link blackholed) absorbs many
writes into the kernel buffer before it starts failing, and the failure
arrives on the write timeout, not on the first lost message. The failure
is also terminal: a transport-level write failure closes the connection
with the error recorded, so later writes fast-fail, `Closed()` turns true
for background writers, and a blocked `ReadMessage` wakes. Even an
unchecked write is therefore bounded by a single write timeout — on a
stream that enforces deadlines; over a deadline-less stream the bound does
not exist (the upgrade is refused if you set one anyway — see Transports
above) — but the
error is still the only place the application learns *why* the session
ended, and discarding it turns a diagnosable failure into a mystery.

```go
// good: a failed write means the transport is broken — the connection
// is already marked dead; log the reason and let the loop exit.
if err := c.WriteMessage(op, data); err != nil {
    log.Printf("session write failed: %v", err)
    break
}

// bad: the write fails on a stalled transport and the connection dies —
// the failure is bounded, but the application threw away the only
// evidence of why, and the handler reports a bare transport error
// where "peer stopped reading after N messages" would have pointed at
// the real problem.
_ = c.WriteMessage(op, data)
```

### `OpText` is for text; `OpBinary` is for bytes

Text frames must be valid UTF-8 (RFC 6455 §5.6). A write that is not is
refused before it reaches the wire — the connection stays open, but an
unchecked refusal reads exactly like the silent loss above.

```go
// good: raw byte sequences travel as binary; structured data as JSON.
err := c.WriteBinary(protobufBuf)
err = c.WriteJSON(event)

// bad: arbitrary bytes on the text path fail the write; if the error is
// unchecked, the application believes the data was delivered.
c.WriteMessage(OpText, rawBytes)
```

### Closing: three steps, straight out of the RFC

RFC 6455 §7.1.1 gives clean closure as a worked example: "call `shutdown()`
with SHUT_WR on the socket, call `recv()` until obtaining a return value of 0
indicating that the peer has also performed an orderly shutdown, and finally
call `close()` on the socket." The API is that example, one method per step:

```go
// The reader: pump until the read ends, then take the transport down.
for {
    op, data, err := c.ReadMessage()
    if err != nil {
        break                 // io.EOF clean; *CloseError carries the peer's code
    }
    // ...
}
_ = c.Close()

// The writer: say goodbye, run the read side to its terminal, then take
// the transport down.
_ = c.WriteMessage(ws.OpText, []byte("last word"))
_ = c.Shutdown(ws.StatusGoingAway, "leaving")
_ = c.Drain()                 // consumes the traffic, reports the close code
_ = c.Close()
```

`Shutdown` is §7.1.2's *Start the WebSocket Closing Handshake*: it puts the
close frame on the wire and stops this side sending *data* (`WriteMessage` then
fails with `ErrClosed`, per §5.5.1) — while control frames stay writable, because
§5.5.2 still owes a pong until a close frame is **received** and still permits a
ping until the connection closes — and it leaves the transport up and the read
side live. That matters — §7.1.5 defines the connection's close code as the first
close frame **received**, so reading is the only way to learn it, and §5.5.1
lets the peer keep sending until it has sent its own close.

`Close` is §7.1.1's *Close the WebSocket Connection*: it closes the transport.
It never blocks and never writes, so it cannot queue behind a stalled peer and
needs no timeout. Called without a preceding `Shutdown` it is an abrupt close —
no close frame goes out, and the peer resolves the connection to 1006 — which is
what a bare `defer c.Close()` cleanup does when the application never said
goodbye.

`Drain` is §7.1.1's middle step — the *recv() until 0* — as one call: it runs
the read side to its terminal, discards the traffic on the way, and returns the
terminal (`io.EOF` for a clean end, `*CloseError` carrying the peer's code
otherwise). It is the writer's half's tool: after `Shutdown` it is the only way
to learn the connection's close code without running the message loop. Like
any read it belongs to the pumping goroutine — never run it concurrently with
the read loop — and its wait is the read wait: bounded by the keepalive window
when one is set, by the transport otherwise (bound it with `SetReadDeadline`
before calling). On a session, pings are answered automatically while it runs,
exactly as `ReadMessage` answers them.

The answer the peer gets in the close frame echoes the peer's own code:
the frame it sent is the authority for the closing exchange, so the echo
keeps the peer's own frame consistent with the read side's resolution of it
— a usable 1016–2999 code is echoed, not downgraded, exactly as browsers
do. Records pinned on this posture: `TestPeerCloseEchoesAcceptedCodes`.

There is deliberately no method that *waits* for the closing handshake
without reading — only reading can finish it, and a blocking `Close` would
deadlock the moment a handler closed from its own goroutine, which is the
common case.

### Teardown is bounded, not instant

`Shutdown` writes a close frame, and that write is bounded by the connection's
`WithWriteTimeout` (falling back to a fixed 5 s when unset), and it queues
behind an in-flight data write — so a `Shutdown` aimed at a stalled peer can
wait on the order of the write timeout. `Close` itself is not bounded by
anything: it takes no write lock and performs no write.

```go
// good: the write timeout is the staleness budget. A service that wants
// fast teardown of dead sessions sets it to what it can afford to wait;
// the close bound follows it.
c, err := up.Upgrade(w, r, ws.WithWriteTimeout(2*time.Second))

// bad: WithWriteTimeout(0) restores unbounded writes — a blackholed peer
// now pins the read loop (pong write, keepalive probe) and holds the
// write mutex against Close, all indefinitely.
c, err := up.Upgrade(w, r, ws.WithWriteTimeout(0))
```

### A ping is a write, and all writes share one lock

The automatic pong and the keepalive probe take the same write mutex as
the application's data frames, bounded by the same write timeout. A peer
that sends pings but never reads can pin the pumping goroutine until that
bound fires — the bound is the defense, which means the write timeout is
also the per-connection cost an attacker can buy with pings.

```go
// good: keep the write timeout proportional to the number of stalled
// connections you can tolerate at once, and tune WithIdleTimeout to
// match — a keepalive probe cannot get through behind a stalled write,
// so an idle window shorter than the write bound only declares peers
// dead early.

// bad: a 30-minute write timeout for one slow consumer means every
// stalled connection costs a pinned goroutine for 30 minutes.
```

### One pumping goroutine per connection

`ReadMessage` is owned by the goroutine that calls it; that goroutine *is*
the session. Writers may run anywhere, but the reader must not move.

```go
// good: the handler's loop is the reader; background goroutines only
// write, and check c.Closed() before sending.
go func() {
    for msg := range ticker {
        if c.Closed() {
            return
        }
        _ = c.WriteMessage(OpBinary, msg)
    }
}()

// bad: two goroutines calling ReadMessage interleave frame assembly on
// the same scratch buffers; the session desynchronizes in ways that are
// nearly impossible to diagnose.
```

## API

```go
// Server
func NewUpgrader(opts ...Option) *Upgrader
func (u *Upgrader) Upgrade(w http.ResponseWriter, r *http.Request) (*Session, error)
func (u *Upgrader) UpgradeRaw(w http.ResponseWriter, r *http.Request) (*RawConn, error)
// Handle(fn): on handler return, closes with the *CloseError's code,
// 1000 for a nil return, or 1011 for any other error (the session did
// not end normally). HandleRaw is the same contract over a *RawConn.
func (u *Upgrader) Handle(fn func(r *http.Request, c *Session) error) http.Handler
func Handle(fn func(r *http.Request, c *Session) error) http.Handler
func (u *Upgrader) HandleRaw(fn func(r *http.Request, c *RawConn) error) http.Handler
func HandleRaw(fn func(r *http.Request, c *RawConn) error) http.Handler

// Options (shared by server and client where symmetric)
WithCheckOrigin(f)         // default: same-origin when an Origin header is present
WithSubprotocols(...)      // server: select or none (lenient); client: echo is verified
WithMaxMessageSize(n)      // default 16 MiB; non-positive falls back to the default
WithIdleTimeout(d)         // default 60 s window: probe at d, dead at 2d; 0 disables
WithWriteTimeout(d)        // default 30 s write bound; 0 disables; negatives fall back
WithCompression(enabled)   // permessage-deflate (RFC 7692); default true, opt out per upgrader or dial
WithCompressionLevel(l)    // flate level for compression; default flate.DefaultCompression
WithPongHandler(f)         // sessions only: invoked inline by ReadMessage when a pong
                           // arrives; pongs are otherwise invisible (no effect on RawConn)
// Client-only options (ignored on the server side)
WithHeader(k, v)           // a request header on the client handshake (e.g. an API key, an Origin)
WithDialer(f)              // the app owns the transport: f(ctx, url) returns the ready
                           // connection the handshake runs over (custom roots, client
                           // certs for mTLS, proxy tunnels); no library TLS when set
WithDialTimeout(d)         // bounds connect + handshake

// Session
Session.ReadMessage() (op Op, data []byte, err error)
   // a clean end reads as (0, nil, io.EOF); other closes as *CloseError;
   // pings answered automatically, pongs consumed (or WithPongHandler)
Session.WriteMessage(op Op, data []byte) error   // the echo form: the op comes off the wire;
                                                // on a closed conn: recorded error, or ErrClosed
Session.WriteText(s string) error                 // OpText; invalid UTF-8 refused before the wire
Session.WriteBinary(b []byte) error               // OpBinary, bytes untouched
Session.WriteJSON(v any) error                    // marshal (off-lock) then OpText
Session.Ping(payload []byte) error                // application ping (≤125 B); auto-ponged; safe from any goroutine
Session.Shutdown(code int, reason string) error   // start the closing handshake: send the close frame, stop
                                                  // sending, keep reading; returns the write status
Session.Drain() error                             // the read side to its terminal as one call: discards the
                                                  // traffic, returns the terminal (io.EOF or *CloseError)
Session.Close() error                             // close the transport; never blocks, never writes
Session.ID() / Subprotocol() / RemoteAddr() / LocalAddr()
Session.Compressed() bool     // whether permessage-deflate was negotiated on this connection
Session.SetReadDeadline / SetWriteDeadline
Session.Closed() bool         // race-free "am I closed?" for background writers

// RawConn — the protocol core the session is built on (DialRaw / UpgradeRaw):
// every control frame is an event, pings are answered by you, and writes
// can fragment. No WithPongHandler: pongs are events.
type Event struct {
    Op      Op      // OpText, OpBinary, OpPing, OpPong, OpClose
    Payload []byte  // data: the message; ping/pong: the control payload
    Code    int     // OpClose: the resolved close code
    Reason  string  // OpClose: the reason text
}
RawConn.ReadEvent() (Event, error)   // the raw read loop: one event per call, in wire order;
                                     // the peer's close is an OpClose event, then the terminal error
RawConn.WriteFrame(op Op, payload []byte, more bool) error  // raw frame; more=true starts/continues
                                                           // a fragmented message (RFC 6455 §5.4)
RawConn.Pong(payload []byte) error   // the answer to a received ping (≤125 B); you are the responder
RawConn.WriteMessage / WriteText / WriteBinary / WriteJSON / Ping / Closed
RawConn.Shutdown(code int, reason string) error   // start the closing handshake (§7.1.2); returns the
                                                  // close-frame write status; transport stays up
RawConn.Drain() error                             // the read side to its terminal as one call: discards
                                                  // the events, returns the terminal (io.EOF or *CloseError)
RawConn.Close() error                             // close the transport (§7.1.1); abrupt if no Shutdown
RawConn.ID() / Subprotocol() / RemoteAddr() / LocalAddr() / Compressed()

// Sentinels
type Op int  // OpContinuation, OpText, OpBinary, OpClose, OpPing, OpPong
var ErrClosed  // returned by WriteMessage after a normal closure (1000)
io.EOF       // returned by ReadMessage, ReadEvent, and Drain for a clean end

// Client
func Dial(ctx context.Context, url string, opts ...Option) (*Session, error)   // the session view
func DialRaw(ctx context.Context, url string, opts ...Option) (*RawConn, error) // the raw view: keepalive off by
                                         // default (WithIdleTimeout opts in), pongs are events
```

Protocol details: masking enforced both directions, fragmentation support on
read, control-frame validation, ping/pong answered transparently in the
session (auto-pong; in raw mode pings and pongs are events the application
answers),
UTF-8 validation on text frames (RFC 6455 §5.6 — a non-UTF-8 text message
fails the connection with 1007, the close Node's ws and browsers use for
exactly this; `WriteMessage(OpText, …)` with invalid UTF-8 is refused before
it reaches the wire), subprotocol negotiation with token validation on
both sides and client-side echo verification (RFC 6455 §1.9 — a client
offer the server cannot echo is refused, the dial fails if the server
selects a token the client never offered, or several at once, and a
server-advertised token that is not a valid token fails its handshake with
400), close-code semantics per RFC
6455, and CR/LF rejection in client request headers and subprotocols. The
single-value handshake headers are single-valued on both sides:
several `Sec-WebSocket-Version` or `Sec-WebSocket-Key` lines fail the
handshake with 400 (server) / fail the dial (client, for a duplicated
`Sec-WebSocket-Accept` on the 101), every `Sec-WebSocket-Protocol` line
shares one token space on both sides, and a `Close` reason that is not
valid UTF-8 is dropped rather than put on the wire (RFC 6455 §5.5).

## Security

The protocol-level protections from the [OWASP WebSocket Security Cheat
Sheet](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html)
are built in; the rest are application responsibilities, and the seams
below are where they live.

**The library owns (nothing to do):**

- **WSS.** `Dial` uses TLS with the system root store for `wss://` by
  default; `WithDialer` replaces the transport entirely when you need
  custom roots, client certificates, or a proxy tunnel (the dialer owns
  the transport, and the library applies no TLS of its own when one is
  set). Serve behind TLS; never put `ws://` in production. The
  standard-library shape is: dial TCP, wrap it in `tls.Client` with the
  app's `RootCAs` and client `Certificates`, run `Handshake()`, and hand
  the ready connection to the library:

  ```go
  ws.WithDialer(func(_ context.Context, u *url.URL) (net.Conn, error) {
      conn, err := net.Dial("tcp", u.Host)
      if err != nil {
          return nil, err
      }
      tconn := tls.Client(conn, &tls.Config{
          ServerName:   u.Hostname(),
          RootCAs:      appRoots, // the app's CA pool, not the system store
          Certificates: []tls.Certificate{clientCert}, // mTLS
      })
      if err := tconn.Handshake(); err != nil {
          _ = conn.Close()
          return nil, err
      }
      return tconn, nil
  })
  ```

  The server side is ordinary TLS plus middleware: the listener verifies
  a presented chain (`ClientCAs` and `tls.VerifyClientCertIfGiven`), an
  `http.Handler` in front of the upgrader refuses requests that arrived
  without a verified certificate, and the handler reads the client
  identity off `r.TLS.PeerCertificates`. Executable: `ws`
  `ExampleWithDialer_mtls`; the full mTLS path is covered in `e2e/`.
  `ExampleWithDialer` shows the seam itself: a `wss://` URL over raw TCP
  because the dialer's policy says no TLS.
- **RFC 6455 core, plus permessage-deflate (RFC 7692).** Version 13 only;
  the only reserved (RSV) bit used is RSV1, and only when permessage-deflate
  is negotiated. Compression is on by default (matching browsers and the
  Node ws client) and is opt-out via `WithCompression(false)` on an upgrader
  or `Dial`; `WithCompressionLevel` tunes the level. The library negotiates
  per-message (no context takeover) compression with a full 15-bit window and
  enforces `MaxMessageSize` on the *decompressed* size, so a high-ratio
  payload cannot inflate unboundedly. See `doc/COMPRESSION.md`.
- **Origin validation on every handshake** (CSWSH). Strict same-origin by
  default — no `CheckOrigin: always true`; override with `WithCheckOrigin`
  as an explicit allowlist, never a denylist. Behind a TLS-terminating
  proxy the default cannot see the real scheme — see the proxy note in
  the application-owned section below.
- **Message size bound** (DoS). Default 16 MiB; for chat-style traffic the
  cheat sheet's ~64 KiB is a sane cap — set it per endpoint:
  `WithMaxMessageSize(64 << 10)`.
- **Dead-peer detection.** Keepalive ping/kill (`WithIdleTimeout`, default
  60 s) so idle or dead connections do not accumulate.
- **Bounded writes.** A blackholed peer cannot wedge a connection
  (`WithWriteTimeout`, default 30 s) or hold the close open.
- **Close-code hygiene.** Invalid or must-not-set codes received fail the
  connection with 1002 and are never echoed; a close reason from the peer
  that is not valid UTF-8 is a protocol error, failed with 1002 and never
  delivered to the application; our own forbidden codes go out with an
  empty payload; a non-UTF-8 close reason we write is dropped (the frame
  carries the code alone), so only UTF-8 ever goes on the wire.
- **Request hygiene.** Handshake bodies rejected, pipelined bytes rejected,
  client request headers/subprotocols with CR/LF rejected, and
  duplicate single-value handshake headers (Version, Key, Accept) rejected
  on both sides.

**The application owns** (each item below is a cheat-sheet requirement the
library deliberately leaves to you, with the seam where it goes):

*Origin policy — an explicit allowlist, not just same-origin.* The default
is a safe floor; production traffic usually wants a named list:

```go
trusted := map[string]bool{
    "https://app.example.com":   true,
    "https://admin.example.com": true,
}
up := ws.NewUpgrader(ws.WithCheckOrigin(func(r *http.Request) bool {
    if origin := r.Header.Get("Origin"); origin != "" {
        return trusted[origin] // browsers always send Origin
    }
    // No Origin means a programmatic client (browsers cannot omit it).
    // Let its token decide; strict deployments can just return false.
    return r.Header.Get("Authorization") != ""
}))
```

A programmatic client is free to *present* an Origin to receive
browser-equivalent policy treatment: `ws.Dial` sends it via
`ws.WithHeader("Origin", …)`, and the Node `ws` library takes an
`origin` option — that is how the e2e Node interop passes the demo's
default same-origin check.

*Behind a TLS-terminating proxy, the default origin check is the wrong
tool.* The proxy clears `request.TLS`, so the default derives the scheme
as `http` and compares Origin against `http://<Host>`: a legitimate
https origin is rejected, and a browser page served from the same host
over plain http — a different origin by the browser's own rules — passes
the check, opening cross-site WebSocket hijacking for same-name
deployments. Such deployments must set `WithCheckOrigin` with an
allowlist that validates Origin against the scheme the proxy forwarded
(`X-Forwarded-Proto` as the proxy sets it, with the proxy stripping any
client-supplied header):

```go
up := ws.NewUpgrader(ws.WithCheckOrigin(func(r *http.Request) bool {
    origin := r.Header.Get("Origin")
    if origin == "" {
        return r.Header.Get("Authorization") != "" // programmatic clients
    }
    // The proxy terminated TLS, so the scheme comes from the forwarded
    // header, not request.TLS.
    return trusted[origin] && origin == r.Header.Get("X-Forwarded-Proto")+"://"+r.Host
}))
```

*mTLS gate — middleware in front of the upgrader.* The TLS layer verifies
the client chain; a plain `http.Handler` wrapper refuses requests that
arrived without a verified certificate (`r.TLS.PeerCertificates` is the
identity). This is the pattern the demo's `/ws/mtls` endpoint uses.

*Session lifecycle — re-validate, and close on expiry or logout.*
WebSocket sessions outlive ordinary ones, so re-check the session in the
read loop (every 30 minutes is the cheat sheet's figure) and, on logout,
close every connection for that session through a session →
`Session.ID()` map. Pair with `SameSite=Lax` (or `Strict`) cookies so a cross-site
handshake cannot carry the session at all:

```go
if !sessions.Valid(sessionOf(c)) { // re-validation in the read loop
    return &ws.CloseError{Code: ws.StatusPolicyViolation, Reason: "session expired"}
}
```

*Message-level authorization — a connection is not a grant.* Check the
authorization for each action on each message, and reject with 1008:

```go
if msg.Action == "delete_user" && !user.HasRole("admin") {
    return &ws.CloseError{Code: ws.StatusPolicyViolation, Reason: "forbidden"}
}
```

*Flooding and replay resistance.* Bound the message rate in the read loop
(100 messages/minute is the cheat sheet's starting point) and reject
replayed messages with nonces or timestamps:

```go
if !limiter.Allow(c.ID(), time.Now()) {
    return &ws.CloseError{Code: ws.StatusTryAgainLater, Reason: "rate limited"}
}
```

*Logging.* Log connection start and end (user, IP, origin, close code —
`ws.CloseCode(err)` yields the last) and authorization failures; never
log message payloads or tokens.

*Service tunneling (VNC/SSH/FTP over the socket).* If you tunnel a TCP
service, add authentication and target allowlisting beyond the WebSocket
layer — the VNC example below shows the shape: auth and an explicit
per-user target resolution before the byte bridge.

### Deliberate deviations and open choices

Four places where this library is not the strictest possible reading, or where
a resource choice belongs to the operator rather than to the RFC. They are
listed so the next reviewer finds a decision instead of a bug. None of them is
an RFC-correctness gap in the modeled surface: the modeled machines pin what the
RFC requires, and each item below sits either outside those machines or inside a
target set the RFC leaves open.

- **The two size limits answer with different codes, deliberately.** A frame
  that *declares* a length past `maxMessageSize` is answered 1002 (Protocol
  Error): that frame's own framing breaks §5.2. A payload that overflows the
  limit only once expanded is answered 1009 (Message Too Big) — §7.4.2's code for
  a message that is merely large, since nothing about its framing was wrong. The
  models pin the split (the decompressed overflow's target set is `{1002, 1009}`,
  the DEFLATE stream machine's is `{1009}`; `doc/DEFLATE-MACHINE.md`). The limit
  itself is project policy — the RFC bounds no message size — so §7.4 mandates
  neither code; the comment on `errMessageTooBig` carries the reasoning, and
  `errors.Is(err, errMessageTooBig)` matches on both paths if your application
  cares which one fired.
- **A frame's payload buffer is sized from the declared length, before the bytes
  arrive** — so a peer that announces 64 MiB and then stalls costs 64 MiB until
  the read deadline fires. The exposure is `maxMessageSize × open connections`
  and it is the price of the one-allocation-per-message invariant
  (`doc/CONFIDENCE.md`); the alternatives (grow the buffer with the bytes
  received, or refuse a frame whose bytes arrive too slowly) each cost
  something else. Measured and gated as `ENV:declared-length-alloc`
  (`make cost`, `model/cost/README.md`): the buffer is exactly the declared
  length, and a declaration past the limit allocates nothing because the check
  runs first.
- **Decompression scratch is released lazily, not eagerly.** A connection that
  carried a 16 MiB compressed message keeps that output buffer for the *next*
  message even if the next one is 1 KiB, and only then lets it go: `releaseScratch`
  drops a buffer once recent use falls below `cap / 8` (with a 64 KiB floor below
  which holding capacity is not worth the churn). Releasing on the completion of a
  small message rather than at the start of the next one is what keeps the
  steady-state allocation count untouched — the peak is held for exactly one
  message. Measured and gated as `ENV:retained-inflate-scratch` (`make cost`). The
  fixed buffers — the 16 KiB bufio pair and the 32 KiB copy scratch — are not
  part of that story: they never grow.
- **Unknown extensions are ignored; malformed ones are fatal.** An offer naming
  an extension this library does not implement is skipped and the handshake
  completes with no `Sec-WebSocket-Extensions` header — §4.2.2 completes without
  an extension header when the server applies none, and §9.1 puts the verification
  of what was accepted on the client — so a client offering a private extension
  still gets a session, and `permessage-deflate` is negotiated when it appears
  anywhere else in the same offer. What stays fatal is a `permessage-deflate`
  offer whose *syntax* is malformed (400): that is the extension whose meaning we
  would be guessing at, and ambiguity about what the two sides are doing is not
  something to tolerate (see `doc/COMPATIBILITY.md`: shapes, not meanings). An
  `Upgrade: websocket` request over HTTP/1.0 is accepted (no `ProtoMajor` check),
  because a 1.0 client that sends a complete WebSocket handshake is unambiguous;
  that one is declared as `DIFF:http10-upgrade`. Both rules live in
  `negotiateCompression` and the upgrade validation.

## Running

```sh
go test ./...        # library unit tests (the Examples are part of this run)
go vet ./...
make gate            # the full gate: lint + staticcheck + tests + race + fuzz
                     # + bench + MC/DC + branch coverage + e2e
make coverage        # statement coverage (unit suite)
make branchcov       # branch coverage (cmd/branchcov, unit + e2e merged)
make mcdc            # MC/DC audit (cmd/mcdc: required pairs traced to tests)
make cost            # containment: measure the envelopes model/cost/LEDGER.json
                     # names (bounds on what a peer can make the library spend)
make model-hygiene   # the three model artifacts stay separate and keep their own
                     # authority and ledgers (cmd/modelgate; see doc/MODEL-HYGIENE.md)
make model-deletion  # opt-in, not in the gate: re-verify the RFC artifact in a
                     # scratch tree with model/cost and model/live absent
make e2e             # Go e2e + Playwright (Firefox and Chromium)
```

### Demo

```sh
go run ./cmd/certgen -dir e2e/certs
DEMO_TOKEN=secret go run ./cmd/demo -addr :8443 -certs e2e/certs
# open https://localhost:8443/ in a browser; console shows the echo test
```

For test harnesses the demo also accepts `:0` (an ephemeral port) and a
`-report host:port` flag: it then binds its listeners and reports the actual
bound addresses back over that callback connection, so the harness can
discover the demo's ports without any fixed value. The Go e2e and the
Playwright global setup use exactly this to run the demo on ephemeral ports.

`/ws/bearer` accepts the token two ways: the `Authorization: Bearer …`
header, or `?token=…` on the URL. The query-param channel exists because
browsers cannot set custom request headers on a `WebSocket` handshake, so
the browser-facing demo (and the Playwright suite) authenticates with
`?token=`; header-based bearer is exercised by the Node interop suite.
`/ws/info` reports the server-side view of a connection (whether
permessage-deflate was negotiated — the browser `WebSocket` API exposes no
such property) and is what the browser compression assertion reads.

### E2E tests

```sh
cd e2e
npm install
npx playwright install chromium firefox   # one-time
npm test                                  # browsers: echo, subprotocols, binary,
                                          # bearer accept/reject, mTLS rejection, close codes
npm run test:go                           # Go client: full mTLS path (cert presented →
                                          # session opens → identity greeting → echo)
npm run test:all                          # both
```

No test relies on a fixed port or a fixed shared path. The Go e2e
(`e2e_test.go`) and the Playwright global setup (`global-setup.ts`) both
build the demo and its throwaway certificates into a fresh temp directory
and start it on ephemeral ports, learning the real addresses from the
demo's `-report` callback (Playwright re-evaluates its config in every
worker, so the ports live in the once-per-run `globalSetup`, which sets
`WS_BASE_URL` for the workers). Repeated or parallel runs cannot collide.

**Why the mTLS positive path is a Go test, not a browser test:** Chromium
and Firefox refuse to present client certificates on connections whose
server certificate they do not trust, and the demo server intentionally
uses a self-signed CA (`ignoreHTTPSErrors` does not lift that restriction
for client-auth connections). The browser suites therefore verify the
mTLS *rejection* path (no cert → 403 before the upgrade); the *positive*
path is driven end-to-end by a real `ws.Dial` client with a real client
certificate against the real demo binary (`e2e/e2e_test.go`).

## Specification references

`doc/` carries the governing spec and reference material:

| Document | Status | Why |
|---|---|---|
| `rfc6455.txt` | **Governing** — fully implemented and vector-pinned | The WebSocket protocol itself |
| `rfc7692.txt` | **Implemented** — permessage-deflate (RFC 7692), on by default | The only extension with universal browser support; design and interop evidence in `doc/COMPRESSION.md` |
| `rfc8307.txt` | Reference only | Defines `/ws://host/.well-known/…` URI conventions; no protocol mechanics, nothing to implement |
| `rfc8441.txt` | **Implemented** — the server-side extended-CONNECT branch of `Upgrader.Upgrade`; proven end-to-end by `e2e/h2` (a real `x/net/http2` extended-CONNECT client) | WebSockets over HTTP/2; the same handler serves it when the HTTP/2 server routes extended CONNECT |
| `rfc9220.txt` | **Implemented** — the same extended-CONNECT branch plus `SessionOnStream` for external HTTP/3 stacks; proven end-to-end by `e2e/h3` (a real quic-go HTTP/3 server) | WebSockets over HTTP/3; no browser ships it; the quic-go dependency lives in the separate `e2e/h3` module, so the root `go.mod` stays dependency-free |

## A VNC-shaped example

Browser VNC client → policy-gated bridge → backing VNC server on `:5900`:

```go
mux.Handle("/vnc", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    user, err := authenticate(r)                     // bearer or mTLS identity
    if err != nil {
        http.Error(w, "unauthorized", http.StatusUnauthorized)
        return
    }
    target, err := resolveTarget(user, r)            // allowlist: who may view what
    if err != nil {
        http.Error(w, "forbidden", http.StatusForbidden)
        return
    }
    c, err := up.Upgrade(w, r)
    if err != nil {
        return
    }
    defer c.Close()
    if err := bridge(c, target); err != nil {        // two goroutines pumping bytes
        log.Printf("vnc bridge for %s failed: %v", user, err)
    }
}))

func bridge(c *ws.Session, target string) error {
    vnc, err := net.Dial("tcp", target)
    if err != nil {
        _ = c.Shutdown(ws.StatusUnexpectedCondition, "backend unreachable")
        return err
    }
    defer vnc.Close()
    errCh := make(chan error, 2)
    go func() {                                       // browser -> vnc
        for {
            op, data, err := c.ReadMessage()
            if op == 0 || err != nil {
                errCh <- err
                return
            }
            if _, err := vnc.Write(data); err != nil {
                errCh <- err
                return
            }
        }
    }()
    go func() {                                       // vnc -> browser
        buf := make([]byte, 64<<10)
        for {
            n, err := vnc.Read(buf)
            if n > 0 {
                _ = c.WriteMessage(ws.OpBinary, buf[:n])
            }
            if err != nil {
                errCh <- err
                return
            }
        }
    }()
    err := <-errCh
    _ = c.Shutdown(ws.StatusNormalClosure, "")       // say goodbye, then...
    _ = c.Close()                                    // ...unwind the other pump
    return err
}
```

The server never speaks VNC; it is a policy- and auth-gated byte bridge —
which is exactly the shape this API is built for.
