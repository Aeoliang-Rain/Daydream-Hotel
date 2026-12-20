import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { createInterface } from "node:readline";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { localAgent, studioAgent } from "./dist/agent.js";

async function fixture(t, studio = false) {
  const credential = `dhr1_${randomBytes(32).toString("base64url")}`;
  const code = randomUUID();
  const calls = [];
  const server = createServer(async (req, res) => {
    assert.equal(req.url, studio ? "/agent/v1/studio-build" : "/agent/v1");
    assert.equal(req.method, "POST");
    assert(!req.headers.cookie && !req.headers.origin);
    let raw = "";
    for await (const buf of req) raw += buf;
    const body = JSON.parse(raw);
    calls.push(body);
    const reply = (obj) => res.end(JSON.stringify(obj));
    if (body.op === "pair") {
      assert(!req.headers.authorization);
      return reply({ pairing: code, expiresIn: 180, credential });
    }
    assert.equal(req.headers.authorization, `Bearer ${credential}`);
    if (body.op === "cancel") {
      res.writeHead(307, { Location: "/unexpected" });
      return res.end();
    }
    if (body.op === "discover") {
      res.statusCode = 403;
      return reply({ error: "AUTOMATION_DENIED", private: credential });
    }
    if (body.op === "compile")
      return reply({ package: "sample", trial: { ok: true }, source: "hash" });
    if (body.op === "invoke") return reply({ value: { done: true } });
    if (body.op === "revoke") return reply({ ok: true });
    reply({ state: "completed" });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  return { port: server.address().port, calls, code, credential };
}
const action = () => ({
  dream: randomUUID(),
  request: randomUUID(),
  kind: "invoke",
  name: "music.pause",
  version: 1,
  input: {},
});
test("no authority before pairing, no redirects, no retries, revocation clears authority", async (t) => {
  const f = await fixture(t);
  for (const port of ["http://localhost", "81", 0, -1, 65536])
    assert.throws(() => localAgent(port, "test"));
  const client = localAgent(f.port, "Test CLI");
  await assert.rejects(client.discover(), /PAIR_REQUIRED/);
  const [p1, p2] = await Promise.all([client.pair(), client.pair()]);
  assert.deepEqual(p1, p2);
  assert.deepEqual(p1, { pairing: f.code, expiresIn: 180 });
  assert.equal(f.calls.length, 1);
  const input = action();
  assert.deepEqual(await client.invoke({ ...input, op: "pair", endpoint: "outside" }), {
    value: { done: true },
  });
  assert.deepEqual(f.calls[1], { op: "invoke", ...input });
  await assert.rejects(client.cancel(), /REDIRECT_FORBIDDEN/);
  assert.deepEqual(await client.status(input.request), { state: "completed" });
  await client.revoke();
  await assert.rejects(client.invoke(input), /PAIR_REQUIRED/);
  assert.deepEqual(
    f.calls.map((x) => x.op),
    ["pair", "invoke", "cancel", "status", "revoke"],
  );
});
function launch(t, f, mcp) {
  const bin = fileURLToPath(new URL("./bin/daydream-agent.mjs", import.meta.url));
  const child = spawn(process.execPath, [bin, String(f.port), "Tool", ...(mcp ? ["--mcp"] : [])], {
    windowsHide: true,
    stdio: "pipe",
  });
  let errors = "";
  child.stderr.setEncoding("utf8").on("data", (m) => {
    errors += m;
  });
  t.after(() => {
    if (child.exitCode === null) child.kill();
    assert(!errors.includes(f.credential));
  });
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  const write = (message) => child.stdin.write(`${JSON.stringify(message)}\n`);
  const read = async () => {
    const { value, done } = await lines.next();
    assert(!done && !value.includes(f.credential));
    return JSON.parse(value);
  };
  const end = async () => {
    const stopped = once(child, "exit");
    child.stdin.end();
    assert.equal((await stopped)[0], 0);
    assert.equal(errors, "");
  };
  return { read, write, end };
}
test(
  "CLI keeps credentials off stdout and skips fabricated operations",
  { timeout: 15000 },
  async (t) => {
    const f = await fixture(t);
    const { read, write, end } = launch(t, f, false);
    assert.deepEqual(await read(), { pairing: f.code, expiresIn: 180 });
    write({ op: "discover" });
    assert.equal((await read()).error, "AUTOMATION_DENIED");
    write({ op: "approve" });
    assert.equal((await read()).error, "INVALID_COMMAND");
    write({ op: "invoke", ...action() });
    assert.equal((await read()).result.value.done, true);
    await end();
    assert.deepEqual(
      f.calls.map((x) => x.op),
      ["pair", "discover", "invoke"],
    );
  },
);
test(
  "MCP lifecycle, explicit pairing, error and operation results",
  { timeout: 15000 },
  async (t) => {
    const f = await fixture(t);
    const { read, write, end } = launch(t, f, true);
    let id = 0;
    async function rpc(method, params) {
      write({ jsonrpc: "2.0", id: ++id, method, params });
      const reply = await read();
      assert.equal(reply.id, id);
      return reply;
    }
    const call = (name, args = {}) => rpc("tools/call", { name, arguments: args });
    assert.equal(
      (
        await rpc("initialize", {
          protocolVersion: "2025-11-25",
          clientInfo: { name: "tester", version: "0" },
          capabilities: {},
        })
      ).result.protocolVersion,
      "2025-11-25",
    );
    write({ jsonrpc: "2.0", method: "notifications/initialized" });
    const { tools } = (await rpc("tools/list")).result;
    assert.deepEqual(
      tools.map((x) => x.name),
      [
        "dream_pair",
        "dream_discover",
        "dream_invoke",
        "dream_status",
        "dream_cancel",
        "dream_revoke",
      ],
    );
    assert.equal(f.calls.length, 0);
    assert.equal((await call("dream_approve")).error.code, -32602);
    assert.equal(JSON.parse((await call("dream_pair")).result.content[0].text).pairing, f.code);
    assert.equal((await call("dream_discover")).result.isError, true);
    assert.equal(
      JSON.parse((await call("dream_invoke", action())).result.content[0].text).value.done,
      true,
    );
    await end();
    assert.deepEqual(
      f.calls.map((x) => x.op),
      ["pair", "discover", "invoke"],
    );
  },
);

test("object invocations send just the authorized operation", async (t) => {
  const f = await fixture(t);
  const client = localAgent(f.port, "Reader");
  await client.pair();
  const q = {
    dream: randomUUID(),
    request: randomUUID(),
    kind: "object",
    input: { resource: "journal", object: randomUUID(), mode: "search", query: "夏日" },
  };
  await client.invoke({ ...q, allow: true });
  assert.deepEqual(f.calls.at(-1), { op: "invoke", ...q });
  const cloud = {
    ...q,
    request: randomUUID(),
    input: { cloud: true, resource: "journal", object: "first", mode: "preview" },
  };
  await client.invoke({ ...cloud, allow: true });
  assert.deepEqual(f.calls.at(-1), { op: "invoke", ...cloud });
  assert(!JSON.stringify(f.calls).includes("pairedReader"));
});

test("Studio reuses local pairing for a single compile and has no traveler actions", async (t) => {
  const f = await fixture(t, true);
  const client = studioAgent(f.port, "Build Helper");
  assert.equal(client.invoke, undefined);
  await assert.rejects(client.compile("abc"), /PAIR_REQUIRED/);
  const pair = await client.pair();
  assert.deepEqual(pair, { pairing: f.code, expiresIn: 180 });
  const trial = { name: "notes.list", input: {} };
  assert.equal((await client.compile("test", trial)).package, "sample");
  assert.deepEqual(f.calls[1], { op: "compile", source: "test", trial });
  await assert.rejects(client.compile("test", trial), /PAIR_REQUIRED/);
});
