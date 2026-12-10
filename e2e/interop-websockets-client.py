#!/usr/bin/env python3
"""Cross-implementation interop: Python's `websockets` library (a completely
separate codebase) as the CLIENT, our Go server as the peer. The demo server
must already be running (e2e_test.go's TestMain handles that under `go
test`; pass the base address to run it standalone).

The version pin lives in e2e/Containerfile: the compatibility matrix cites
the pinned release, not the floating latest (doc/COMPATIBILITY.md).

The checks mirror interop-node-client.mjs — same surface, independent
implementation — plus one extra: the wire shape of websockets' compressed
messages is pinned here, because the Go server's lenient decompression
(DIFF:deflate-stream-incomplete in model/impl/DIFFERENCES.json) is the
acceptance that makes this interop work, and a shape change in the peer
would silently retire that evidence.
"""

import asyncio
import json
import os
import ssl
import sys
import zlib

import websockets
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed, InvalidStatus
from websockets.extensions.permessage_deflate import PerMessageDeflate
from websockets.frames import Frame

BASE = sys.argv[1] if len(sys.argv) > 1 else ""
if not BASE:
    print("usage: interop-websockets-client.py <ws|wss base URL>", file=sys.stderr)
    sys.exit(2)

TOKEN = os.environ.get("DEMO_TOKEN")
if not TOKEN:
    print("DEMO_TOKEN is not set — the demo server's bearer credential", file=sys.stderr)
    sys.exit(2)

# The demo caps messages at 1 MiB; 4 MiB keeps the interop clear of any
# size-boundary behaviour on either side.
MAX_SIZE = 2**22

fails = []


def tls_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # the demo uses a throwaway self-signed CA
    return ctx


def connect_kwargs(**extra):
    kw = {"max_size": MAX_SIZE}
    if BASE.startswith("wss:"):
        kw.setdefault("ssl", tls_context())
    # The asyncio client sends no Origin header by default (the Node ws
    # library is the same), so the origin gate is exercised explicitly.
    kw.setdefault("origin", BASE.replace("wss:", "https:").replace("ws:", "http:"))
    kw.update(extra)
    return kw


async def open(url, **extra):
    return await connect(url, **connect_kwargs(**extra))


async def echo(url, message, binary=False, **extra):
    ws = await open(url, **extra)
    try:
        await ws.send(message)
        return await ws.recv()
    finally:
        await ws.close()


async def main():
    # 1. text echo
    r = await echo(BASE + "/ws/echo", "hello from websockets")
    if not isinstance(r, str) or r != "hello from websockets":
        fails.append(f"text echo: {r!r}")

    # 2. permessage-deflate: the Go server must negotiate it (websockets
    #    offers it by default) and report it on its side. /ws/info carries
    #    the server's view, because the client extension is internal state.
    async with await open(BASE + "/ws/info") as ws:
        info = json.loads(await ws.recv())
        if not info.get("compressed"):
            fails.append(f"permessage-deflate not negotiated: {info}")

    # 3. the wire shape websockets emits for compressed messages is pinned
    #    here: the DEFLATE stream carries no final block (BFINAL=0) and no
    #    RFC 7692 7.2.1 completion tail. That is the shape our lenient
    #    decompression (the completion tail appended by the Go server)
    #    accepts — DIFF:deflate-stream-incomplete. A peer that started
    #    emitting the conforming shape would silently retire that
    #    evidence, so the shape is asserted, not assumed.
    async with await open(BASE + "/ws/echo") as ws:
        live = ws.protocol.extensions[0]
        fresh = PerMessageDeflate(
            remote_no_context_takeover=live.remote_no_context_takeover,
            local_no_context_takeover=live.local_no_context_takeover,
            remote_max_window_bits=live.remote_max_window_bits,
            local_max_window_bits=live.local_max_window_bits,
        )
        wire = fresh.encode(Frame(2, b"shape probe")).data
        dec = zlib.decompressobj(-15)
        out = dec.decompress(wire)
        try:
            dec.decompress(b"")
            complete = dec.eof
        except EOFError:
            complete = False
        if out != b"shape probe":
            fails.append(f"shape probe does not decode: {out!r}")
        if complete:
            fails.append("websockets wire is a complete stream: the pinned "
                         "no-final-block shape changed")

    # 4. compressed binary echo, 512 KiB of repetitive data
    comp = bytearray(1 << 19)
    for i in range(len(comp)):
        comp[i] = (i * 13) & 0xFF
    r = await echo(BASE + "/ws/echo", bytes(comp))
    if r != bytes(comp):
        fails.append("compressed binary echo mismatch")

    # 5. binary echo, 1 MiB (the demo's own limit)
    big = bytearray(1 << 20)
    for i in range(len(big)):
        big[i] = (i * 7) & 0xFF
    r = await echo(BASE + "/ws/echo", bytes(big))
    if r != bytes(big):
        fails.append("binary echo mismatch")

    # 6. subprotocol negotiation
    async with await open(BASE + "/ws/echo", subprotocols=["vnc1"]) as ws:
        if ws.subprotocol != "vnc1":
            fails.append(f"subprotocol: {ws.subprotocol}")

    # 7. bearer token via header — something browsers cannot do
    r = await echo(BASE + "/ws/bearer", "websockets bearer",
                   additional_headers={"Authorization": f"Bearer {TOKEN}"})
    if r != "websockets bearer":
        fails.append(f"bearer echo: {r!r}")

    # 8. wrong token -> 401 before the upgrade
    try:
        await open(BASE + "/ws/bearer",
                   additional_headers={"Authorization": "Bearer wrong"})
        fails.append("wrong bearer token opened a session")
    except InvalidStatus as e:
        if e.response.status_code != 401:
            fails.append(f"wrong token: expected 401, got {e.response.status_code}")

    # 9. wrong origin -> 403 before the upgrade (the origin gate is
    #    exercised explicitly: the asyncio client sends no Origin by default)
    try:
        await open(BASE + "/ws/echo", origin="https://evil.example")
        fails.append("wrong origin opened a session")
    except InvalidStatus as e:
        if e.response.status_code != 403:
            fails.append(f"wrong origin: expected 403, got {e.response.status_code}")

    # 10. controlled close: 1001 "going away"
    async with await open(BASE + "/ws/goodbye") as ws:
        if await ws.recv() != "hello":
            fails.append("goodbye: did not receive the hello first")
        try:
            await ws.recv()
            fails.append("goodbye: no close after the hello")
        except ConnectionClosed as e:
            if e.code != 1001 or e.reason != "going away":
                fails.append(f"goodbye close: {e.code} {e.reason!r}")

    if fails:
        print("FAIL\n  " + "\n  ".join(fails), file=sys.stderr)
        sys.exit(1)
    print(f"websockets {websockets.__version__} client interop: all checks passed")


asyncio.run(main())
