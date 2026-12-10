#!/usr/bin/env python3
"""Cross-implementation interop: Python's `websockets` library as the
SERVER, our Go client as the peer. Binds an ephemeral (OS-assigned) port
and reports the actual address to the harness over a reserved callback
connection given as argv[1] (host:port), so the Go test learns the port
without any fixed value — the same port-report handshake as
interop-node-server.mjs and cmd/demo's -report.

The version pin lives in e2e/Containerfile (doc/COMPATIBILITY.md cites
the pinned release, not the floating latest).
"""

import asyncio
import signal
import socket
import sys

import websockets
from websockets.asyncio.server import serve

CALLBACK = sys.argv[1] if len(sys.argv) > 1 else ""

# The Go client sends up to 512 KiB; 4 MiB keeps the interop clear of any
# size-boundary behaviour on either side.
MAX_SIZE = 2**22


async def handler(connection):
    async for message in connection:
        if message == "close-me":
            await connection.close(4001, "bye from websockets")
            return
        # str echoes as text, bytes as binary — the type is the opcode.
        await connection.send(message)


async def main():
    server = await serve(handler, "127.0.0.1", 0, compression="deflate",
                         max_size=MAX_SIZE)
    addr = f"127.0.0.1:{server.server.sockets[0].getsockname()[1]}"
    print(f"websockets server listening on {addr} "
          f"(websockets {websockets.__version__})", flush=True)
    if CALLBACK:
        # The callback listener is bound and reserved by the harness before
        # it launched us, so this connect completes in the kernel backlog and
        # the report is delivered whenever the harness accepts.
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        host, port = CALLBACK.rsplit(":", 1)
        try:
            sock.connect((host, int(port)))
            sock.sendall(addr.encode() + b"\n")
        finally:
            sock.close()
    # Stay alive until the harness stops us: the Go client dials after the
    # report, and its close ends the session, not the server. As the
    # container's PID 1, SIGTERM is ignored by default (the kernel init
    # behaviour), so install the handler that shuts the server down
    # instead of waiting for podman's fallback SIGKILL.
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    loop.add_signal_handler(signal.SIGTERM, stop.set)
    await stop.wait()
    server.close()
    await server.wait_closed()


asyncio.run(main())
