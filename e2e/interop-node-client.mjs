// Cross-implementation interop: Node's `ws` library (a completely separate
// codebase) as the CLIENT, our Go server as the peer. The demo server must
// already be running (e2e_test.go's TestMain handles that when this runs
// under `go test`; pass the base address to run it standalone).
import WebSocket from "ws";

const BASE = process.argv[2];
if (!BASE) {
  console.error("usage: node interop-node-client.mjs <ws|wss base URL>");
  process.exit(2);
}
const tlsOpts = BASE.startsWith("wss:") ? { rejectUnauthorized: false } : {};
// The demo's default origin policy compares the Origin header against
// scheme://Host, so the origin must mirror the actual dialed host:port.
const origin = BASE.replace(/^wss:/, "https:").replace(/^ws:/, "http:");

const fails = [];

function open(url, opts = {}) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, {
      ...tlsOpts,
      origin,
      ...opts,
    });
    ws.on("open", () => resolve(ws));
    ws.on("error", (e) => reject(e));
  });
}

async function echo(url, message, { binary = false, headers } = {}) {
  const ws = await open(url, { headers });
  const reply = await new Promise((resolve, reject) => {
    ws.on("message", (d, isBinary) => {
      ws.close();
      resolve({ data: d, isBinary });
    });
    ws.on("error", (e) => reject(e));
    ws.send(message, binary ? { binary: true } : undefined);
  });
  ws.terminate();
  return reply;
}

// 1. text echo
let r = await echo(BASE + "/ws/echo", "hello from node");
if (String(r.data) !== "hello from node" || r.isBinary) {
  fails.push(`text echo: ${String(r.data)}`);
}

// 2. permessage-deflate: the Go server must negotiate it (the Node ws
//    library offers it by default) and the echo must survive compression
//    in both directions. 512 KiB of repetitive data compresses well.
const compMsg = Buffer.alloc(1 << 19);
for (let i = 0; i < compMsg.length; i++) compMsg[i] = (i * 13) & 0xff;
const compWs = await open(BASE + "/ws/echo", { perMessageDeflate: true });
if (!String(compWs.extensions).includes("permessage-deflate")) {
  fails.push(`permessage-deflate not negotiated: ${compWs.extensions}`);
}
const compReply = await new Promise((resolve, reject) => {
  compWs.on("message", (d) => {
    compWs.close();
    resolve(d);
  });
  compWs.on("error", (e) => reject(e));
  compWs.send(compMsg, { binary: true });
});
if (!Buffer.from(compReply).equals(compMsg)) {
  fails.push("compressed binary echo mismatch");
}
compWs.terminate();

// 2. binary echo, 1 MiB
const big = Buffer.alloc(1 << 20);
for (let i = 0; i < big.length; i++) big[i] = (i * 7) & 0xff;
r = await echo(BASE + "/ws/echo", big, { binary: true });
if (!r.isBinary || !Buffer.from(r.data).equals(big)) {
  fails.push("binary echo mismatch");
}

// 3. subprotocol negotiation
const ws = await open(BASE + "/ws/echo", { protocols: ["vnc1"] });
if (ws.protocol !== "vnc1") fails.push(`subprotocol: ${ws.protocol}`);
ws.close();
await new Promise((r) => setTimeout(r, 200));

// 4. bearer token via header — something browsers cannot do
const TOKEN = process.env.DEMO_TOKEN;
if (!TOKEN) {
  throw new Error("DEMO_TOKEN is not set — the demo server's bearer credential");
}
r = await echo(BASE + "/ws/bearer", "node bearer", {
  headers: { Authorization: `Bearer ${TOKEN}` },
});
if (String(r.data) !== "node bearer") fails.push(`bearer echo: ${String(r.data)}`);

// 5. wrong token -> 401 before the upgrade
try {
  await open(BASE + "/ws/bearer", { headers: { Authorization: "Bearer wrong" } });
  fails.push("wrong bearer token opened a session");
} catch (e) {
  if (!/401/.test(String(e))) fails.push(`wrong token: expected 401, got ${e}`);
}

// 6. controlled close: 1001 "going away"
const gws = await open(BASE + "/ws/goodbye");
const close = await new Promise((resolve) =>
  gws.on("close", (code, reason) => resolve({ code, reason: reason.toString() }))
);
if (close.code !== 1001 || close.reason !== "going away") {
  fails.push(`goodbye close: ${JSON.stringify(close)}`);
}

if (fails.length > 0) {
  console.error("FAIL\n  " + fails.join("\n  "));
  process.exit(1);
}
console.log("node-client interop: all checks passed");
