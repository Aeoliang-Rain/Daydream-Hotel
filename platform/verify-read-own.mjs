import assert from "node:assert/strict";
import { randomUUID as uuid } from "node:crypto";
import { readFileSync } from "node:fs";
import { validOwnRead } from "./sdk/dist/program.js";

const name = "reading.progress";
const actionVersion = 1;
const operation = { kind: "readOwn", name, actionVersion };

// A minimal test guest. ddh_input remembers the JSON length at 64 and
// returns the input pointer 128. ddh_invoke copies the one-digit progress
// value from the final state.value into its fixed JSON result in memory.
// No constant test response could satisfy the two different accounts.
function reader() {
  const output = Buffer.from('{"value":{"progress":0}}');
  const input = [0, 65, 192, 0, 32, 0, 54, 2, 0, 65, 128, 1, 11];
  const invoke = [
    0,
    65,
    output.indexOf("0"),
    65,
    192,
    0,
    40,
    2,
    0,
    65,
    253,
    0,
    106,
    45,
    0,
    0,
    58,
    0,
    0,
    66,
    output.length,
    11,
  ];
  const code = [2, input.length, ...input, invoke.length, ...invoke];
  const wasm = Buffer.concat([
    Buffer.from(
      "0061736d01000000010a0260017f017f6000017e03030200010503010001072303066d656d6f72790200096464685f696e70757400000a6464685f696e766f6b650001",
      "hex",
    ),
    Buffer.from([10, code.length, ...code, 11, output.length + 6, 1, 0, 65, 0, 11, output.length]),
    output,
  ]);
  assert(WebAssembly.validate(wasm));
  return wasm;
}
export function installOwnReader(pkg, hash) {
  const source = JSON.parse(
    readFileSync(new URL("./fixtures/programs/points/dream.json", import.meta.url), "utf8"),
  );
  const wasm = reader();
  pkg.layers.issuer = {
    ...source.layers.issuer,
    body: wasm.toString("base64url"),
    sha256: hash(wasm),
  };
  if (pkg.layers.bridge?.role === "local") {
    pkg.layers.bridge = {
      ...pkg.layers.bridge,
      requires: { ...pkg.layers.bridge.requires, issuer: source.layers.issuer.interface },
    };
    pkg.layers.main.requires = { bridge: pkg.layers.bridge.interface };
  } else {
    pkg.layers.bridge = {
      ...source.layers.bridge,
      requires: { issuer: source.layers.issuer.interface },
    };
    pkg.layers.main.requires = { bridge: source.layers.bridge.interface };
  }
  pkg.layers.main.allow = [name];
  pkg.actions.push({
    ...source.actions[0],
    name,
    permission: name,
    sideEffect: "none",
    risk: "medium",
    input: {},
    output: { progress: "integer" },
    cloud: { operation: "readOwn", resource: "journal", key: "page" },
  });
  assert(validOwnRead(pkg));
  for (const alter of [
    (a) => {
      a.cloud.key = "@private";
    },
    (a) => {
      a.cloud.key = "日".repeat(33);
    },
    (a) => {
      a.cloud.member = "self";
    },
    (a) => {
      a.cloud.resource = "photos";
    },
    (a) => {
      a.audience.push("ai");
    },
    (a) => {
      a.input = { member: "string" };
    },
    (a) => {
      a.sideEffect = "write";
    },
    (_, r) => {
      r.encrypted = true;
    },
  ]) {
    const other = structuredClone(pkg);
    alter(other.actions.at(-1), other.resources[0]);
    assert(!validOwnRead(other));
  }
}
export async function verifyOwnReader({ session, external, ctx, read, decide, db, rpc }) {
  const policy = await rpc("functionPolicy", {}, "admin");
  const change = (value) => rpc("setFunctionPolicy", value, "admin");
  const target = { ...ctx, name, actionVersion, source: "main" };
  const approve = (subject, allow) =>
    rpc("allowFunction", { ...target, allow }, "traveler", 200, subject);
  const alice = external;
  const bob = session();
  await bob.send("me", {}, 200, "bob", { interactive: true });
  const setup = async (client, subject, page) => {
    const { run } = await client.send("startPrivacyRun", { ...ctx, source: "main" }, 200, subject);
    const poll = (payload, status = 200) => client.send("privacyRead", payload, status, subject);
    const get = (op = operation, resource = "journal") => read(run, resource, op);
    const seed = get({
      kind: "commit",
      request: uuid(),
      actions: [{ kind: "kvSet", key: "page", value: page }],
    });
    assert.equal((await poll(seed)).state, "approved");
    return { get, poll, subject, client, page, run };
  };
  const enabled = await change({ ...policy, enabled: true });
  try {
    const a = await setup(alice, "alice", 3);
    const b = await setup(bob, "bob", 8);
    assert.equal((await a.poll(a.get(), 403)).error, "FUNCTION_CONSENT_REQUIRED");
    await approve("alice", true);
    assert.equal((await b.poll(b.get(), 403)).error, "FUNCTION_CONSENT_REQUIRED");
    await approve("bob", true);
    assert.equal(
      (await rpc("callFunction", { ...target, request: uuid(), input: {} }, "traveler", 403)).error,
      "PRIVACY_REQUIRED",
    );
    await a.poll(a.get({ ...operation, key: "first" }), 400);
    await a.poll(a.get({ ...operation, member: uuid() }), 400);
    await a.poll(a.get(operation, "health"), 403);
    for (const actor of [a, b]) {
      const query = actor.get();
      const challenge = await actor.poll(query);
      assert.equal(challenge.state, "pending");
      assert.equal(challenge.value, undefined);
      const page = await decide(challenge, "once", actor.client.cookie);
      assert(page.includes(name));
      const result = await actor.poll(query);
      assert.equal(result.state, "approved");
      assert.deepEqual(result.value.value, { progress: actor.page });
      await actor.poll(query, 410);
      const { rowCount } = await db.query(
        "SELECT 1 FROM function_receipt WHERE dream=$1 AND request=$2",
        [ctx.dream, query.request],
      );
      assert.equal(rowCount, 0);
    }
    const pending = a.get();
    await decide(await a.poll(pending), "once");
    await approve("alice", false);
    await a.poll(pending, 403);
    await approve("bob", false);
    for (const actor of [a, b])
      await actor.client.send("endPrivacyRun", { ...ctx, run: actor.run }, 200, actor.subject);
    console.log(
      "Own progress: signed Wasm sees only the actor's declared KV after explicit approval and a separate hotel reminder. Distinct values, no raw bypass, no replay, no saved payload, revoke before delivery OK",
    );
  } finally {
    await change({ ...policy, revision: enabled.revision });
  }
}
