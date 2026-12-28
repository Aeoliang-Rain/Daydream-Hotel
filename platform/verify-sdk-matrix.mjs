import assert from "node:assert/strict";
import { createHash, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import init from "./device/dist/device/device.js";
import { client, manage as clientPolicy } from "./sdk/dist/client.js";
import { manage as creatorPolicy, developer } from "./sdk/dist/developer.js";
import { bindHost } from "./sdk/dist/host.js";
import { clipboard, dream, verifyProgram } from "./sdk/dist/index.js";
import { signedExample, traveler } from "./verify-sessions.mjs";
import { fixtureSource } from "./checks/verify-source.mjs";

// Built-ins have a distribution origin, never a privileged execution mode.
// Install identical signed examples under two local IDs, as for two catalogs.
async function pair(args, name) {
  const official = await signedExample(args, name, "内置示例", `builtin-${name}`);
  const external = await signedExample(args, name, "第三方示例", `external-${name}`);
  assert.notEqual(official.dream, external.dream);
  assert.equal(official.digest, external.digest);
  return [official, external];
}

export async function clipboardPair(args) {
  const samples = await pair(args, "clipboard");
  for (const ctx of samples) {
    await args.rpc("allowProgram", { dream: ctx.dream, digest: ctx.digest, allow: ["localCompute"] });
    const { epoch, result } = await args.rpc("open", ctx);
    await verifyProgram(result, ctx.digest);
    ctx.epoch = epoch;
  }
  return samples;
}
export function clipboardStatus(rpc, ctx, format, status = 200) {
  const { input } = clipboard.status("read", format);
  return rpc(
    "check",
    { ...ctx, clipboardProbe: { ...input, source: ctx.source, bytes: 0 } },
    "traveler",
    status,
  );
}

async function library({ rpc, db, builder, instance }) {
  const source = fixtureSource(db, "matrix-library");
  const { id: dream } = await rpc(
    "create",
    {
      slug: "matrix-library",
      title: "分层授权示例",
      category: "阅读",
      summary: "旅者个人笔记",
      source,
    },
    "studio",
  );
  const version = "1.0.0";
  const manifest = {
    books: [{ author: "作者", title: "书" }],
    format: "daydream.library/1",
    sdk: 4,
    version,
  };
  const digest = createHash("sha256").update(JSON.stringify(manifest)).digest("hex");
  const revision = "dc".repeat(20);
  const signature = sign(
    null,
    Buffer.from(["ddh-library-v1", instance, dream, revision, source, digest].join("\n")),
    builder.privateKey,
  );
  await rpc("queue", { dream, revision }, "studio");
  await db.query(
    "INSERT INTO edition(dream_id,digest,version,revision,sdk,manifest,signature) VALUES($1,$2,$3,$4,4,$5,$6)",
    [dream, digest, version, revision, manifest, signature],
  );
  await db.query(
    "UPDATE build_job SET status='verified',digest=$1 WHERE dream_id=$2 AND revision=$3",
    [digest, dream, revision],
  );
  await rpc("publish", { dream, digest, policy: "compatible" }, "studio");
  for (const cap of ["open", "read", "write"]) await rpc("grant", { dream, cap });
  return { dream, digest, version, sdk: 4 };
}

async function scopeTest(args, ctx) {
  const { rpc, hotel, keys } = args;
  const transport =
    (product, status = 200) =>
    (cmd, data) =>
      rpc(cmd, data, product, status);
  const account = await client(transport("traveler")).account();
  const own = developer(transport("studio"));
  assert((await own.projects()).some((p) => p.id === ctx.dream));
  assert((await client(transport("traveler")).catalog()).some((p) => p.id === ctx.dream));
  const traveler = clientPolicy(transport("traveler"));
  const studio = creatorPolicy(transport("studio"), ctx.dream);
  const borrower = creatorPolicy(transport("studio", 403));
  const admin = clientPolicy(transport("admin"));
  const userState = await traveler.get();
  assert.equal(userState.self, account.id);
  assert.equal(userState.people, undefined);
  assert.equal((await studio.get()).self, account.id);
  assert.equal((await admin.get()).self, account.id);
  const preview = [account.id, "clipboardReadImage", ctx.dream];
  const expected = await admin.preview(...preview);
  assert.equal(expected.revision, userState.revision);
  const seen = [];
  const book = await library(args);
  const host = bindHost(
    book,
    {},
    () => rpc("capabilities", { dream: book.dream }),
    async (cmd, data) => {
      seen.push({ cmd, data });
      return rpc(cmd, data);
    },
    async () => {},
    () => {},
  );
  try {
    const app = dream(host.bridge);
    const state = await app.capabilities();
    assert(!("people" in state));
    // Runtime JS must refuse the restricted operation even without TS types.
    const input = { preview: { person: account.id, cap: preview[1], target: ctx.dream } };
    await assert.rejects(host.bridge.request("sdkPolicy", input), /DENIED/);
    assert.equal(seen.length, 0);
    for (const attempt of [clientPolicy(transport("traveler", 403)), borrower]) {
      assert.equal((await attempt.preview(...preview)).error, "DENIED");
    }
    for (const forbidden of ["projects", "forgeState", "storage", "restore", "setSdkPolicy"]) {
      await assert.rejects(host.bridge.request(forbidden, {}), /DENIED/);
    }
    assert.equal(seen.length, 0);
    const saved = await app.records.write("own", "matrix", 0);
    assert(Number.isSafeInteger(saved.revision) && saved.revision > 0);
    const read = await app.records.read("own");
    assert.equal(read.value, "matrix");
    assert.equal(read.revision, saved.revision);
    assert.deepEqual(
      seen.map((s) => s.cmd),
      ["check", "write", "read"],
    );
    const payload = seen.at(-1).data;
    assert.equal(payload.protocolVersion, 4);
    assert.equal(payload.hostSdkVersion, ctx.hostSdkVersion);
    assert.equal(payload.dream, book.dream);
    for (const product of ["admin", "studio"]) await rpc("read", payload, product, 403);
    await rpc("revoke", { dream: book.dream, cap: "read" });
    await rpc("read", payload, "traveler", 403);
  } finally {
    host.close();
  }
  // Role checks precede RPC body parsing. Even an operator who also owns
  // this dream must use the correct product for these operations.
  for (const wrong of ["studio", "admin"]) {
    await rpc("check", ctx, wrong, 403);
    await rpc("open", ctx, wrong, 403);
  }
  await developer(transport("traveler", 403)).projects();
  await developer(transport("admin", 403)).projects();
  for (const role of ["traveler", "studio"]) {
    await rpc("storage", {}, role, 403);
    await rpc("setLoginPolicy", {}, role, 403);
    await rpc("restore", { scope: "hotel", point: crypto.randomUUID() }, role, 403);
  }
  await rpc("me", {}, "studio", 403, "bob");
  for (const product of ["traveler", "studio", "admin"]) {
    for (const other of ["traveler", "studio", "admin"]) {
      if (other !== product) await rpc("me", {}, product, 403, "alice", keys[other]);
    }
    const git = await fetch(`${hotel}/private/git`, {
      method: "POST",
      headers: { "x-hotel-key": keys[product] },
    });
    assert.equal(git.status, 403);
    const code = (await git.json()).error;
    assert.equal(code, product === "studio" ? "GIT_DENIED" : "DENIED");
  }
  await own.forge.state();
  await developer(transport("traveler", 403)).forge.state();
  console.log(
    "SDK scopes: same actor and policy preview via dream bridge, client and developer entries. Instance preview admin only. Runtime, source, Git ticket, recovery and management checks isolated",
  );
}

export async function verifyMatrix(args) {
  const { rpc } = args;
  const [a, b] = await clipboardPair(args);
  await scopeTest(args, a);
  const manage = clientPolicy((cmd, data) => rpc(cmd, data, "admin"));
  const studio = creatorPolicy((cmd, data) => rpc(cmd, data, "studio"), a.dream);
  const cap = "clipboardReadImage";
  const original = (await manage.get()).modes.find((item) => item.cap === cap)?.mode ?? "open";
  assert.equal(original, "open");
  const rev = async () => (await manage.get()).revision;
  const change = async (mode) => manage.set(await rev(), cap, mode, []);
  const ask = async (status) => manage.decide(await rev(), cap, a.dream, status);
  const denied = async (ctx, reason = "CAPABILITY_DISABLED") => {
    assert.equal((await clipboardStatus(rpc, ctx, "image", 403)).error, reason);
    assert.equal((await clipboardStatus(rpc, ctx, "text")).result.allowed, true);
  };
  const allowed = async (ctx) =>
    assert.equal((await clipboardStatus(rpc, ctx, "image")).result.allowed, true);
  for (const ctx of [a, b]) await allowed(ctx);
  await change("disabled");
  for (const ctx of [a, b]) await denied(ctx);
  await change("specified");
  await denied(a);
  await ask("specified");
  await allowed(a);
  await denied(b);
  await change("approval");
  await denied(a, "APPROVAL_REQUIRED");
  await studio.request(await rev(), cap, "手势贴入单张图片");
  await denied(a, "APPROVAL_REQUIRED");
  await ask("approved");
  await allowed(a);
  await denied(b, "APPROVAL_REQUIRED");
  await ask("revoked");
  await denied(a, "APPROVAL_REQUIRED");
  await change("open");
  for (const ctx of [a, b]) await allowed(ctx);
  await studio.set(await rev(), cap, "open", [{ who: "Everyone", effect: "Block" }]);
  await denied(a, "POLICY_DENIED");
  await allowed(b);
  await studio.set(await rev(), cap, "open", []);
  await allowed(a);
  await rpc("revoke", { dream: a.dream, cap: "open" });
  await clipboardStatus(rpc, a, "image", 403);
  await allowed(b);
  console.log(
    "SDK operation: signed builtin and third party, same account, four policy modes, approval revocation, app restrictions, user revoke and image vs text OK",
  );
  await privateBoundary(args, manage);
}

async function privateBoundary(args, admin) {
  await init({
    module_or_path: readFileSync(new URL("./device/dist/device/device_bg.wasm", import.meta.url)),
  });
  const [a, b] = await pair(args, "courier");
  const user = await traveler(args, a, "matrixreader", ["localCompute"]);
  await user.call("allowProgram", { dream: b.dream, digest: b.digest, allow: ["localCompute"] });
  b.epoch = (await user.call("open", b)).epoch;
  const device = await user.add();
  const rev = async () => (await admin.get()).revision;
  const cap = "e2eeRead";
  const original = (await admin.get()).modes.find((item) => item.cap === cap)?.mode ?? "disabled";
  try {
    const left = await device.exec("create");
    const right = await device.exec("create", {}, 200, { ...b, source: "bridge" });
    const begin = (ctx, session) =>
      device.exec("begin", { session, permission: cap, purpose: "自测只读" }, 403, {
        ...ctx,
        source: "bridge",
      });
    await admin.set(await rev(), cap, "open", []);
    for (const [ctx, room] of [
      [a, left],
      [b, right],
    ])
      assert.equal((await begin(ctx, room.session)).error, "READER_NOT_APPROVED");
    await admin.trustReader(await rev(), a.dream, a.digest, true);
    const missing = await device.exec(
      "list",
      { session: left.session, permission: cap, ticket: "unapproved" },
      403,
    );
    assert.equal(missing.error, "CONSENT_EXPIRED");
    const grant = await device.choose(left.session, "read");
    assert.deepEqual((await device.exec("list", grant)).items, []);
    await device.exec("send", grant, 403);
    await device.exec("list", grant, 403, { ...b, source: "bridge" });
    assert.equal((await begin(b, right.session)).error, "READER_NOT_APPROVED");
    await admin.trustReader(await rev(), a.dream, a.digest, false);
    await device.exec("list", grant, 403);
    console.log(
      "SDK sensitive data: both unapproved packages denied, trusted account consent scoped to app, version, device and room. No send, cross-dream read or post-revocation use",
    );
  } finally {
    device.vault.free();
    await admin.set(await rev(), cap, original, []);
  }
}
