import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { readFileSync } from "node:fs";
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
    if (studio && body.op === "capabilities")
      return reply({ ...candidate, dream: body.dream, digest: body.digest });
    if (studio && body.op === "publish") return reply(receipt);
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
function launch(t, f, mcp, studio = false) {
  const bin = fileURLToPath(
    new URL(studio ? "./bin/daydream-studio.mjs" : "./bin/daydream-agent.mjs", import.meta.url),
  );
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

test("REQ-08: automation.openapi.json validates discover, requestMicrophone, nullable object, and studio-build", () => {
  const spec = JSON.parse(
    readFileSync(new URL("./automation.openapi.json", import.meta.url), "utf8"),
  );
  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

  function resolveRef(node) {
    if (!node || typeof node !== "object" || !node.$ref) return node;
    const parts = node.$ref.replace(/^#\//, "").split("/");
    let cur = spec;
    for (const part of parts) cur = cur[part];
    return cur;
  }

  function matches(rawSchema, value) {
    const schema = resolveRef(rawSchema);
    if (!schema || typeof schema !== "object") return true;
    if (schema.oneOf) return schema.oneOf.filter((s) => matches(s, value)).length === 1;
    if (schema.anyOf) return schema.anyOf.some((s) => matches(s, value));
    if (Object.hasOwn(schema, "const")) return value === schema.const;
    if (schema.enum) return schema.enum.includes(value);
    if (schema.type === "null") return value === null;
    if (schema.type === "boolean") return typeof value === "boolean";
    if (schema.type === "integer") {
      if (typeof value !== "number" || !Number.isInteger(value)) return false;
      if (schema.minimum !== undefined && value < schema.minimum) return false;
      return true;
    }
    if (schema.type === "string") {
      if (typeof value !== "string") return false;
      if (schema.minLength !== undefined && value.length < schema.minLength) return false;
      if (schema.maxLength !== undefined && value.length > schema.maxLength) return false;
      if (schema.format === "uuid" && !UUID_RE.test(value)) return false;
      if (schema.pattern && !new RegExp(schema.pattern).test(value)) return false;
      return true;
    }
    if (schema.type === "array") {
      if (!Array.isArray(value)) return false;
      return schema.items ? value.every((item) => matches(schema.items, item)) : true;
    }
    if (schema.type === "object") {
      if (!value || typeof value !== "object" || Array.isArray(value)) return false;
      if (schema.required && !schema.required.every((k) => Object.hasOwn(value, k))) return false;
      const props = schema.properties ?? {};
      for (const [k, v] of Object.entries(value)) {
        if (Object.hasOwn(props, k)) {
          if (!matches(props[k], v)) return false;
        } else if (schema.additionalProperties === false) {
          return false;
        }
      }
      return true;
    }
    return true;
  }

  const v1Req = spec.paths["/agent/v1"].post.requestBody.content["application/json"].schema;
  const v1Res = spec.paths["/agent/v1"].post.responses["200"].content["application/json"].schema;
  const studioReq =
    spec.paths["/agent/v1/studio-build"].post.requestBody.content["application/json"].schema;
  const studioRes =
    spec.paths["/agent/v1/studio-build"].post.responses["200"].content["application/json"].schema;

  // 1. invoke with requestMicrophone
  assert.equal(
    matches(v1Req, {
      op: "invoke",
      kind: "requestMicrophone",
      dream: randomUUID(),
      request: randomUUID(),
      input: {},
    }),
    true,
  );
  // Unknown kind rejected
  assert.equal(
    matches(v1Req, {
      op: "invoke",
      kind: "adminShell",
      dream: randomUUID(),
      request: randomUUID(),
      input: {},
    }),
    false,
  );

  // 2. discover 200 with requestMicrophone + object: null, local object, and cloud object
  const baseDiscover = {
    dream: randomUUID(),
    actions: [],
    views: ["requestMicrophone", "read"],
    viewsPaused: false,
    perMinute: 10,
    once: true,
    expiresIn: 600,
    foreground: true,
  };
  assert.equal(matches(v1Res, { ...baseDiscover, object: null }), true);
  assert.equal(
    matches(v1Res, {
      ...baseDiscover,
      object: { resource: "journal", object: randomUUID(), mode: "get" },
    }),
    true,
  );
  assert.equal(
    matches(v1Res, {
      ...baseDiscover,
      object: { resource: "journal", object: "first", mode: "preview", cloud: true },
    }),
    true,
  );
  // Extra undeclared property rejected under additionalProperties: false
  assert.equal(matches(v1Res, { ...baseDiscover, object: null, leakedSecret: "x" }), false);

  // 3. /agent/v1/studio-build pair, compile (with & without trial), revoke + responses
  assert.equal(matches(studioReq, { op: "pair", caller: "Build Helper" }), true);
  assert.equal(matches(studioReq, { op: "compile", source: "{}" }), true);
  assert.equal(
    matches(studioReq, {
      op: "compile",
      source: "{}",
      trial: { name: "notes.list", input: {}, state: { lines: [] } },
    }),
    true,
  );
  assert.equal(matches(studioReq, { op: "compile", source: "{}", unexpected: true }), false);
  assert.equal(matches(studioReq, { op: "revoke" }), true);
  assert.equal(matches(studioReq, { op: "capabilities", ...target }), true);
  assert.equal(
    matches(studioReq, { op: "publish", ...target, base: null, policy: "compatible" }),
    true,
  );
  assert.equal(
    matches(studioReq, { op: "publish", ...target, base: null, policy: "force" }),
    false,
  );
  assert.equal(matches(studioReq, { op: "publish", ...target, policy: "compatible" }), false);
  assert.equal(matches(studioRes, candidate), true);
  assert.equal(matches(studioRes, receipt), true);
  assert.equal(
    matches(studioRes, {
      pairing: randomUUID(),
      credential: `dhr1_${"A".repeat(43)}`,
      expiresIn: 180,
    }),
    true,
  );
  assert.equal(matches(studioRes, { package: "pkg", source: "hash", trial: null }), true);
  assert.equal(matches(studioRes, { package: "pkg", source: "hash", trial: { ok: true } }), true);
  assert.equal(matches(studioRes, { ok: true }), true);
});

const target = { dream: randomUUID(), digest: "a".repeat(64) };
const receipt = {
  ...target,
  job: randomUUID(),
  revision: "b".repeat(40),
  inputSha256: "c".repeat(64),
  terms: "d".repeat(64),
};
const candidate = {
  ...receipt,
  version: "1.0.0",
  base: null,
  host: { publish: true, capabilities: true, compileLocal: false, tools: true },
  instance: { allowWasm: true, allowRust: false, rustOnline: false, revision: 1 },
  authorization: { queue: true, publish: true },
  quota: { pending: 1, limit: 10, remaining: 9 },
  candidate: {
    current: false,
    enabled: true,
    protocol: true,
    input: true,
    signed: true,
    sourcePolicy: true,
    eligible: true,
    recheckAtPublish: true,
  },
  tool: { publish: true, perMinute: 12, remaining: 11, expiresIn: 600 },
};
for (const mode of ["CLI", "MCP"]) {
  test(
    `Studio ${mode} uses an explicit candidate grant and a single publication`,
    { timeout: 30000 },
    async (t) => {
      const f = await fixture(t, true);
      const mcp = mode === "MCP";
      const { write, read, end } = launch(t, f, mcp, true);
      let next = 0;
      const request = (method, params) => {
        write({ jsonrpc: "2.0", method, params, id: ++next });
        return read();
      };
      async function send(op, args = {}) {
        if (!mcp) {
          write({ op, ...args });
          return read();
        }
        const response = await request("tools/call", { name: `studio_${op}`, arguments: args });
        return JSON.parse(response.result.content[0].text);
      }
      if (mcp) {
        const init = await request("initialize", { protocolVersion: "2025-06-18" });
        assert.equal(init.result.serverInfo.name, "daydream-studio");
        write({ jsonrpc: "2.0", method: "notifications/initialized" });
        const names = (await request("tools/list", {})).result.tools.map((x) => x.name);
        assert.deepEqual(names.sort(), [
          "studio_capabilities",
          "studio_compile",
          "studio_pair",
          "studio_publish",
          "studio_revoke",
        ]);
      }
      assert.equal((await send("capabilities", target)).error, "PAIR_REQUIRED");
      assert.deepEqual(await send("pair"), { pairing: f.code, expiresIn: 180 });
      assert.deepEqual(await send("capabilities", target), candidate);
      assert.equal(
        (await send("publish", { ...target, base: null, policy: "force" })).error,
        "INVALID_COMMAND",
      );
      assert.equal(
        (await send("publish", { ...target, base: null, policy: "compatible", login: "other" }))
          .error,
        "INVALID_COMMAND",
      );
      assert.deepEqual(
        await send("publish", { ...target, base: null, policy: "compatible" }),
        receipt,
      );
      assert.equal((await send("capabilities", target)).error, "PAIR_REQUIRED");
      await end();
      assert.deepEqual(f.calls, [
        { op: "pair", caller: "Tool" },
        { op: "capabilities", ...target },
        { op: "publish", ...target, base: null, policy: "compatible" },
      ]);
    },
  );
}
test("Studio Skill documents exactly the SDK commands", () => {
  const skill = readFileSync(new URL("./skills/daydream-studio/SKILL.md", import.meta.url), "utf8");
  const api = JSON.parse(
    readFileSync(new URL("./automation.openapi.json", import.meta.url), "utf8"),
  );
  for (const item of api.paths["/agent/v1/studio-build"].post.requestBody.content[
    "application/json"
  ].schema.oneOf)
    assert(skill.includes(`studio_${item.properties.op.const}`));
});
