// A local, synthetic hotel, not a replacement frontend. The checked-in points
// program runs in the product. Only its cloud Wasm and ledger are hosted here.
// The ledger is ephemeral, with a fixed synthetic hotel date for repeat claims.
import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";

const sha = (input) => createHash("sha256").update(input).digest("hex");
const source = readFileSync(new URL("../fixtures/programs/points/dream.json", import.meta.url));
const program = JSON.parse(source);
const manifest = structuredClone(program);
for (const layer of Object.values(manifest.layers)) layer.body = undefined;
const digest = sha(JSON.stringify(manifest));
const issuer = Buffer.from(program.layers.issuer.body, "base64url");
assert.equal(sha(issuer), manifest.layers.issuer.sha256);
const wasm = new WebAssembly.Module(issuer);
program.layers.issuer.body = undefined;
const configuration = program.actions.find((a) => a.name === "points.claim").cloud;
assert.equal(configuration.operation, "daily");

function callGuest(request) {
  const { memory, ddh_input, ddh_invoke } = new WebAssembly.Instance(wasm, {}).exports;
  const data = Buffer.from(JSON.stringify(request));
  const ptr = ddh_input(data.length);
  new Uint8Array(memory.buffer, ptr, data.length).set(data);
  const out = ddh_invoke();
  const response = JSON.parse(
    Buffer.from(memory.buffer, Number(out >> 32n), Number(out & 0xffffffffn)),
  );
  assert(!response.error);
  return response.value;
}

export function inviteBusiness({ instance, users, product, legal }) {
  // The same dream and per-member cloud ledger survive re-authentication
  // and a second run with a fresh browser context and manual configuration.
  const dream = randomUUID();
  const ledger = new Map();
  const claims = [];
  const jobs = new Map([...users.keys()].map((pool) => [pool, randomUUID()]));
  const revision = sha("loopback points source").slice(0, 40);
  const inputSha256 = sha(source);
  // Candidate verification and publishing authorization are independent
  // upstream assertions. This test does not enlist a Git server or a signer.
  const settings = { allowRust: false, allowWasm: true, rustOnline: false, revision: 1 };
  const active = new Map();
  const day = "2000-01-01";
  const balance = (pool) => ledger.get(pool)?.balance ?? (pool === "first" ? 100 : 200);
  function reply(message, pool) {
    const { command: op, data, subject } = message;
    if (op === "loginPolicy") {
      assert.equal(product, "admin");
      return { revision: 1, modes: ["internal"] };
    }
    if (op === "buildPolicy") return settings;
    if (op === "jobs") {
      assert.equal(product, "studio");
      assert.equal(data.dream, subject);
      return [
        {
          id: jobs.get(pool),
          dream_id: subject,
          revision,
          status: "verified",
          digest,
          version: manifest.version,
          protocolVersion: manifest.protocolVersion,
          sdkVersion: manifest.sdkVersion,
          manifestVersion: manifest.manifestVersion,
          created: "2000-01-01T00:00:00Z",
          published: false,
        },
      ];
    }
    if (op === "releaseDetails" || op === "studioCapabilities") {
      assert.equal(product, "studio");
      assert.equal(data.dream, subject);
      assert.equal(data.digest, digest);
      if (op === "releaseDetails") return { digest, revision, manifest };
      return {
        dream: subject,
        digest,
        revision,
        inputSha256,
        base: null,
        terms: legal.digest,
        job: jobs.get(pool),
        version: manifest.version,
        instance: settings,
        authorization: { queue: true, publish: false },
        quota: { pending: 0, limit: 10, remaining: 10 },
        candidate: {
          current: false,
          enabled: true,
          protocol: true,
          input: true,
          signed: true,
          sourcePolicy: true,
          eligible: false,
          recheckAtPublish: true,
        },
        host: { capabilities: true, compileLocal: false, publish: false, tools: false },
      };
    }
    if (op === "legalRead") {
      const snapshot = data?.dream ? { ...legal, scope: `${data.dream}@${data.digest}` } : legal;
      return { snapshot, history: [], state: { accepted: true, choices: {} } };
    }
    if (product !== "traveler") return;
    if (op === "permissions") return ["open", "localCompute"];
    if (op === "capabilities") return { available: ["open", "localCompute"] };
    if (op === "close") {
      active.delete(pool);
      return { closed: true };
    }
    if (!["open", "check", "functionAccess", "callFunction"].includes(op)) return;
    assert.equal(data.dream, dream);
    assert.equal(data.digest, digest);
    if (op === "open" || op === "check") {
      if (op === "open") active.set(pool, subject);
      return {
        state: "CURRENT",
        target: digest,
        epoch: 1,
        deadline: null,
        result: op === "open" ? program : null,
      };
    }
    assert.equal(active.get(pool), subject);
    assert.equal(data.name, "points.claim");
    assert.equal(data.version, program.version);
    assert.equal(data.actionVersion, 1);
    assert.equal(data.source, program.defaultFrontend);
    if (op === "functionAccess") return { enabled: true, allowed: true };
    assert.deepEqual(data.input, {});
    const state = { balance: balance(pool), claimed: ledger.get(pool)?.day === day };
    const value = callGuest({
      identity: { member: subject, dream, instance, name: data.name, day },
      configuration,
      state,
      input: data.input,
    });
    assert.deepEqual(value, {
      balance: state.balance + (state.claimed ? 0 : configuration.amount),
      amount: state.claimed ? 0 : configuration.amount,
      day,
      awarded: !state.claimed,
    });
    ledger.set(pool, value);
    claims.push({ pool, ...value });
    return { name: data.name, version: 1, value };
  }
  const listing = {
    id: dream,
    slug: "points",
    version: manifest.version,
    digest,
    manifest: { ...manifest, localModule: true },
    protocols: [manifest.protocolVersion],
  };
  return {
    reply,
    claims,
    balance,
    listing,
    ledger,
    jobs,
    revision,
    inputSha256,
    amount: configuration.amount,
  };
}
