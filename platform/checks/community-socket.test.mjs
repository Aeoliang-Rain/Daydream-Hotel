// Exercise the actual script injected by the isolated community controller.
// The resource handler is supplied locally. No system WebSocket or network is used.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

const code = readFileSync(new URL("../host/src/trusted_view/community-socket.js", import.meta.url), "utf8");
const origin = "https://community.example.test:8443";
const id = "19b8ef76-3020-4fe5-9684-c1851e38f0a1";
function windowFor(handler, { frame = false, url = origin } = {}) {
  const window = { SharedWorker: class {} };
  const context = {
    window, top: frame ? {} : window, location: new URL(url),
    Event, EventTarget, MessageEvent, CloseEvent, DOMException, URL, TextEncoder,
    fetch: (path, request) => {
      assert(path.startsWith("/.daydream-community/socket/"));
      assert.equal(request.method, "POST");
      assert.equal(request.headers["x-community-socket"], "1");
      assert.equal(request.headers["content-type"], "application/octet-stream");
      assert.equal(request.cache, "no-store");
      assert.equal(request.credentials, "omit");
      assert.equal(request.redirect, "error");
      return handler(path.substring("/.daydream-community/socket/".length), request.body);
    },
  };
  runInNewContext(code, context, { timeout: 4000 });
  return window;
}

const packet = (kind, data = null) => new Response(data, { headers: { "x-frame-kind": kind } });
const opened = (protocol = "") => Response.json({ id, protocol });
const event = (target, type) => new Promise(resolve => target.addEventListener(type, resolve, { once: true }));

test("the community adapter is confined to a secure top-level document", () => {
  const never = () => assert.fail("no request expected");
  for (const options of [{ frame: true }, { url: "http://community.example.test/" }]) {
    const frame = windowFor(never, options);
    assert.equal(frame.WebSocket, undefined);
    assert.equal(typeof frame.SharedWorker, "function");
  }
  const window = windowFor(never);
  assert.equal(window.SharedWorker, undefined);
  assert.equal(Object.getOwnPropertyDescriptor(window, "WebSocket").writable, false);
  for (const url of ["ws://community.example.test:8443/", "wss://elsewhere.example.test:8443/",
    "wss://community.example.test/", "wss://u@community.example.test:8443/", "/events#fragment"]) {
    assert.throws(() => new window.WebSocket(url), { name: "SecurityError" });
  }
});

test("subprotocol and frame types stay in the originating window", { timeout: 4000 }, async () => {
  const incoming = [
    packet("idle"), packet("text", "你好"), packet("binary", Uint8Array.of(7, 0, 255)), packet("close"),
  ];
  const calls = [];
  const { WebSocket } = windowFor((action, body) => {
    calls.push(action);
    if (action === "open") {
      assert.deepEqual(JSON.parse(body), { url: origin.replace("https:", "wss:") + "/events?filter=1", protocols: ["updates"] });
      return opened("updates");
    }
    assert.equal(action, "read/" + id);
    return incoming.shift();
  });
  const ws = new WebSocket("/events?filter=1", "updates");
  ws.binaryType = "arraybuffer";
  assert.equal(ws.readyState, WebSocket.CONNECTING);
  assert.throws(() => ws.send("early"), { name: "InvalidStateError" });
  const received = [];
  ws.onmessage = msg => {
    assert.equal(msg.origin, origin);
    received.push(typeof msg.data === "string" ? msg.data : [...new Uint8Array(msg.data)]);
  };
  const close = event(ws, "close");
  await event(ws, "open");
  assert.equal(ws.readyState, ws.OPEN);
  assert.equal(ws.protocol, "updates");
  assert.equal((await close).wasClean, true);
  assert.equal(ws.readyState, WebSocket.CLOSED);
  assert.deepEqual(received, ["你好", [7, 0, 255]]);
  assert.equal(calls.length, 5);
});

test("ordered writes are bounded and closing cannot send another frame", { timeout: 4000 }, async () => {
  const sent = [];
  let finish;
  const waiting = new Promise(resolve => { finish = resolve; });
  const { WebSocket } = windowFor((action, body) => {
    if (action === "open") return opened();
    if (action === "read/" + id) return waiting;
    if (action === "close/" + id) finish(packet("close"));
    sent.push([action, body]);
    return packet("sent");
  });
  const ws = new WebSocket(origin);
  await event(ws, "open");
  const closed = event(ws, "close");
  const bytes = new Uint8Array([1, 2, 3]);
  ws.send("梦");
  ws.send(bytes);
  assert.equal(ws.bufferedAmount, 6);
  ws.send(new Uint8Array(1048577));
  ws.send("late");
  assert.equal((await closed).code, 1000);
  assert.equal(ws.bufferedAmount, 0);
  assert.deepEqual(sent, [["text/" + id, "梦"], ["binary/" + id, bytes], ["close/" + id, ""]]);
});

test("cancellation during connection closes the late result, without reading", { timeout: 4000 }, async () => {
  const seen = [];
  const { WebSocket } = windowFor(action => {
    seen.push(action);
    return action === "open" ? opened() : packet("sent");
  });
  const ws = new WebSocket("/events");
  const closed = event(ws, "close");
  ws.close();
  ws.close();
  assert.equal((await closed).wasClean, true);
  assert.deepEqual(seen, ["open", "close/" + id]);
});

test("refused operations and unknown frames produce no application message", { timeout: 4000 }, async () => {
  for (const response of [new Response("", { status: 403 }), packet("unexpected", "x")]) {
    const { WebSocket } = windowFor(action => action === "open" ? opened() : response);
    const ws = new WebSocket("/events");
    const output = [];
    ws.onerror = () => output.push("error");
    ws.onmessage = () => output.push("message");
    const close = await event(ws, "close");
    assert.equal(close.code, 1006);
    assert.deepEqual(output, ["error"]);
  }
});
