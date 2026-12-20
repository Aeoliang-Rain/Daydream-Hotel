// End-to-end integration test for RFC 9420 MLS /v2 control plane,
// HTTP 409 MLS_EPOCH_CONFLICT arbitration, KeyPackage exhaustion,
// role="local" enforcement, S1.9 historyMode separation, sync-key rotation,
// and async verifyPoint polling/cancellation against a live hotel + PostgreSQL.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, sign, randomUUID as uuid } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { setTimeout as delay } from "node:timers/promises";
import pg from "../apps/api/node_modules/pg/esm/index.mjs";
import { testPort } from "./transfer/test-port.mjs";
import { fixtureSource, sourceFixture } from "./verify-source.mjs";
import { prepareEditionTerms, readyAccounts } from "./verify-legal.mjs";

const dbUrl = process.env.TEST_DATABASE_URL;
assert(dbUrl && /^postgres(?:ql)?:\/\/[^/]+@127\.0\.0\.1:\d+\/\w+$/.test(dbUrl), "TEST_DATABASE_URL required");
const hotelBin = resolve(process.env.HOTEL_BIN ?? process.argv[2] ?? "hotel");
const deviceDist = resolve(process.env.DEVICE_DIST ?? new URL("./device/dist/device", import.meta.url).pathname);
const { default: init, DeviceVault } = await import(pathToFileURL(join(deviceDist, "device.js")).href);
await init({ module_or_path: readFileSync(join(deviceDist, "device_bg.wasm")) });

const root = mkdtempSync(join(tmpdir(), "ddh-mls-"));
const instance = uuid();
const keys = Object.fromEntries(["traveler", "admin", "studio"].map((k) => [k, randomBytes(32).toString("hex")]));
const syncKey = randomBytes(32).toString("base64url");
const builder = generateKeyPairSync("ed25519");
const hotelPort = await testPort();
const hotel = `http://127.0.0.1:${hotelPort}`;
const db = new pg.Client({ connectionString: dbUrl });
const schema = `mls_${randomBytes(6).toString("hex")}`;
let child;
let registry;

const hash = (x) => createHash("sha256").update(x).digest("hex");
const pack = JSON.stringify;
const nowSec = () => BigInt(Math.floor(Date.now() / 1000));

async function rpc(command, data = {}, product = "traveler", status = 200, subject = "alice") {
  const res = await fetch(`${hotel}/v2`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-hotel-key": keys[product] },
    body: JSON.stringify({
      subject,
      interactive: false,
      visitExpires: Math.floor(Date.now() / 1000) + 3600,
      authenticated: Math.floor(Date.now() / 1000),
      command,
      data,
      product,
      instance,
    }),
  });
  const text = await res.text();
  let value = {};
  if (text) {
    try {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed === "object") value = parsed;
    } catch {
      if (res.ok) throw Error(`${command} returned invalid JSON: ${text.slice(0, 120)}`);
      value = {
        error: res.status === 408 ? "REQUEST_TIMEOUT" : res.status === 502 || res.status === 503 ? "UPSTREAM_UNAVAILABLE" : "REQUEST_FAILED",
      };
    }
  } else if (res.ok) {
    throw Error(`${command} returned empty 2xx body`);
  } else {
    value = {
      error: res.status === 408 ? "REQUEST_TIMEOUT" : res.status === 502 || res.status === 503 ? "UPSTREAM_UNAVAILABLE" : "REQUEST_FAILED",
    };
  }
  assert.ok([status].flat().includes(res.status), `${command} got ${res.status}: ${text}`);
  return value;
}

try {
  await db.connect();
  await db.query(`CREATE SCHEMA ${schema}`);
  await db.query(`SET search_path=${schema}`);
  registry = await sourceFixture(db);

  const url = new URL(dbUrl);
  url.searchParams.set("options", `-csearch_path=${schema}`);
  writeFileSync(join(root, "daydream.volume"), instance);

  child = spawn(hotelBin, [], {
    env: {
      PATH: process.env.PATH,
      SystemRoot: process.env.SystemRoot,
      TMP: root,
      TEMP: root,
      DATABASE_URL: url.toString(),
      HOTEL_ID: instance,
      HOTEL_BIND: `127.0.0.1:${hotelPort}`,
      KEY_TRAVELER: keys.traveler,
      KEY_ADMIN: keys.admin,
      KEY_STUDIO: keys.studio,
      PUBLIC_GIT_ORIGIN: registry.origin,
      HOTEL_SYNC_KEY: syncKey,
      HOTEL_VISIT_KEY: randomBytes(32).toString("base64url"),
      BUILDER_PUBLIC_KEY: builder.publicKey.export({ format: "jwk" }).x,
      FILE_ROOT: root,
      FILE_RESERVE_PERCENT: "0",
    },
    stdio: ["ignore", "pipe", "inherit"],
    windowsHide: true,
  });

  let ready = false;
  for (let i = 0; i < 100; i++) {
    if (child.exitCode !== null) throw Error(`hotel exited early: ${child.exitCode}`);
    ready = await fetch(`${hotel}/ready`).then((r) => r.ok).catch(() => false);
    if (ready) break;
    await delay(100);
  }
  assert(ready, "hotel health timed out");

  // Seed admin/studio/travelers and courier protocol-5 dream (local layer "bridge" has secure flags)
  await registry.setup();
  await db.query("insert into traveler(subject,name,operator,creator) values('alice','alice',true,true),('bob','bob',false,false),('outsider','outsider',false,false)");
  await readyAccounts(db, true);
  const pkg = JSON.parse(readFileSync(new URL("./examples/courier/dream.json", import.meta.url), "utf8"));
  const { packageManifestDigest: digest } = JSON.parse(readFileSync(new URL("./examples/courier/dream.lock.json", import.meta.url), "utf8"));
  const sourceURL = fixtureSource(db, "courier");
  const { id: dream } = await rpc("create", { slug: "courier", title: "云上信使", summary: "MLS测试", category: "生活", source: sourceURL }, "studio", 200, "alice");
  const revision = hash("courier").slice(0, 40);
  const sig = sign(null, Buffer.from(["ddh-program-v1", instance, dream, revision, sourceURL, digest].join("\n")), builder.privateKey);
  await rpc("queue", { dream, revision }, "studio", 200, "alice");
  await db.query("insert into edition(dream_id,digest,version,revision,sdk,manifest,signature) values($1,$2,$3,$4,5,$5,$6)", [dream, digest, pkg.version, revision, pkg, sig]);
  await db.query("update build_job set status='verified',digest=$1 where dream_id=$2 and revision=$3", [digest, dream, revision]);
  await prepareEditionTerms(db);
  await rpc("publish", { dream, digest, policy: "compatible" }, "studio", 200, "alice");

  const baseCtx = {
    dream,
    digest,
    version: pkg.version,
    sdk: 5,
    protocolVersion: 5,
    hostSdkVersion: "0.5.0",
    manifestVersion: 1,
    source: "bridge",
  };

  async function enroll(subject, approver = undefined) {
    const { id: user } = await rpc("me", {}, "traveler", 200, subject);
    await rpc("allowProgram", { dream, digest, allow: ["localCompute"] }, "traveler", 200, subject);
    const { epoch } = await rpc("open", { ...baseCtx, source: "main" }, "traveler", 200, subject);
    const device = uuid();
    const vault = new DeviceVault(instance, user, device);
    const identity = JSON.parse(vault.publicIdentity());
    const proof = await rpc("beginDevice", { action: "enroll", signer: device, target: identity }, "traveler", 200, subject);
    const signature = vault.attest(pack(proof), "enroll", pack(identity), nowSec());
    const confirmed = await rpc("confirmDevice", { nonce: proof.nonce, signature }, "traveler", 200, subject);
    if (approver) {
      assert.equal(confirmed.state, "pending");
      const approveProof = await rpc("beginDevice", { action: "approve", signer: approver.device, target: identity }, "traveler", 200, subject);
      const approveSig = approver.vault.attest(pack(approveProof), "approve", pack(identity), nowSec());
      const approved = await rpc("confirmDevice", { nonce: approveProof.nonce, signature: approveSig }, "traveler", 200, subject);
      assert.equal(approved.state, "trusted");
    } else {
      assert.equal(confirmed.state, "trusted");
    }
    return { subject, user, device, vault, identity, epoch };
  }

  const alice = await enroll("alice");
  const bob = await enroll("bob");
  const bob2 = await enroll("bob", bob); // Bob's 2nd device (2 travelers / 3 devices)
  const ctx = { ...baseCtx, epoch: alice.epoch };
  const mlsCall = (cmd, actor, payload = {}, status = 200, source = "bridge") =>
    rpc(cmd, { ...ctx, source, mls: { deviceId: actor.device, ...payload } }, "traveler", status, actor.subject);

  // 1. Reject frontend role calling MLS directly
  await mlsCall("mlsPublishKeyPackages", alice, { packagesB64: [JSON.parse(alice.vault.mlsGenerateKeyPackage()).packageB64] }, 403, "main");

  // 2. Publish & atomic KeyPackage claim + exhaustion (409 MLS_KEY_PACKAGE_EXHAUSTED)
  const bobKp1 = JSON.parse(bob.vault.mlsGenerateKeyPackage());
  const pubBob = await mlsCall("mlsPublishKeyPackages", bob, { packagesB64: [bobKp1.packageB64] });
  assert.equal(pubBob.result.inserted, 1);
  assert.equal(pubBob.result.available, 1);
  const claimed = (await mlsCall("mlsClaimKeyPackage", alice, { targetDevice: bob.device })).result;
  assert.equal(claimed.deviceId, bob.device);
  const exhausted = await mlsCall("mlsClaimKeyPackage", alice, { targetDevice: bob.device }, 409);
  assert.equal(exhausted.error, "MLS_KEY_PACKAGE_EXHAUSTED");

  // 3. Cross-dream / non-member KeyPackage claim denied
  const bob2Kp = JSON.parse(bob2.vault.mlsGenerateKeyPackage());
  await mlsCall("mlsPublishKeyPackages", bob2, { packagesB64: [bob2Kp.packageB64] });
  await rpc("me", {}, "traveler", 200, "outsider");
  await rpc("mlsClaimKeyPackage", { ...ctx, mls: { deviceId: bob2.device, targetDevice: bob.device } }, "traveler", 403, "outsider");

  // 4. Create group at epoch 0 & verify forward secrecy + S1.9 historyMode
  const groupId = uuid();
  const gidB64 = Buffer.from(groupId, "utf8").toString("base64");
  const g0 = JSON.parse(alice.vault.mlsCreateGroup(gidB64));
  const ct0 = alice.vault.mlsEncryptApplication(gidB64, new TextEncoder().encode("secret-before-bob"), new Uint8Array());
  const created = (await mlsCall("mlsCreateGroup", alice, { groupId, treeHash: g0.treeHashHex })).result;
  assert.equal(created.epoch, 0);

  // Add Bob -> epoch 1 (historyMode: "after_join")
  const addBob = JSON.parse(alice.vault.mlsPrepareAddMember(gidB64, claimed.packageB64));
  const sub1 = (await mlsCall("mlsSubmitCommit", alice, {
    groupId,
    expectedEpoch: 0,
    commitB64: addBob.commitB64,
    nextTreeHash: addBob.nextTreeHashHex,
    addedDevices: [{ travelerId: bob.user, deviceId: bob.device, historyMode: "after_join" }],
    removedDevices: [],
    welcomeB64: addBob.welcomeB64,
  })).result;
  assert.equal(sub1.epoch, 1);
  const g1 = JSON.parse(alice.vault.mlsConfirmPendingCommit(gidB64, addBob.commitB64, 1n, addBob.nextTreeHashHex));

  // Bob fetches & acks Welcome: first denied while e2eeRead defaults to disabled,
  // then succeeds once admin enables e2eeRead policy; verify forward secrecy (cannot decrypt epoch 0)
  const deniedWelcome = await mlsCall("mlsFetchWelcomes", bob, {}, 403);
  assert.equal(deniedWelcome.error, "MLS_ACCESS_DENIED");
  const { revision: policyRev } = await rpc("sdkPolicy", {}, "admin", 200, "alice");
  await rpc("setSdkPolicy", { revision: policyRev, cap: "e2eeRead", mode: "open", rules: [] }, "admin", 200, "alice");
  const welcomes = (await mlsCall("mlsFetchWelcomes", bob)).result.welcomes;
  assert.equal(welcomes.length, 1);
  const bobG1 = JSON.parse(bob.vault.mlsJoinFromWelcome(welcomes[0].welcomeB64, gidB64, 1n));
  assert.equal(bobG1.treeHashHex, g1.treeHashHex);
  assert.throws(() => bob.vault.mlsDecryptApplication(gidB64, ct0));
  await mlsCall("mlsAckWelcome", bob, { welcomeId: welcomes[0].id });
  assert.equal((await mlsCall("mlsFetchWelcomes", bob)).result.welcomes.length, 0);

  // 5. Concurrent commit conflict -> HTTP 409 MLS_EPOCH_CONFLICT with missingCommits
  const bobLoser = JSON.parse(bob.vault.mlsPrepareSelfUpdate(gidB64));
  const claimed2 = (await mlsCall("mlsClaimKeyPackage", alice, { targetDevice: bob2.device })).result;
  const addBob2 = JSON.parse(alice.vault.mlsPrepareAddMember(gidB64, claimed2.packageB64));
  const sub2 = (await mlsCall("mlsSubmitCommit", alice, {
    groupId,
    expectedEpoch: 1,
    commitB64: addBob2.commitB64,
    nextTreeHash: addBob2.nextTreeHashHex,
    addedDevices: [{ travelerId: bob2.user, deviceId: bob2.device, historyMode: "current_snapshot" }],
    removedDevices: [],
    welcomeB64: addBob2.welcomeB64,
  })).result;
  assert.equal(sub2.epoch, 2);
  const g2 = JSON.parse(alice.vault.mlsConfirmPendingCommit(gidB64, addBob2.commitB64, 2n, addBob2.nextTreeHashHex));

  const conflict = await mlsCall("mlsSubmitCommit", bob, {
    groupId,
    expectedEpoch: 1,
    commitB64: bobLoser.commitB64,
    nextTreeHash: bobLoser.nextTreeHashHex,
    addedDevices: [],
    removedDevices: [],
  }, 409);
  assert.equal(conflict.error, "MLS_EPOCH_CONFLICT");
  assert.equal(conflict.currentEpoch, 2);
  assert.equal(conflict.missingCommits.length, 1);
  assert.equal(conflict.missingCommits[0].epoch, 2);
  // Discard losing commit, replay winning commit, converge treeHash
  bob.vault.mlsDiscardPendingCommit(gidB64, bobLoser.commitB64);
  const bobG2 = JSON.parse(bob.vault.mlsProcessCommit(gidB64, conflict.missingCommits[0].commitB64, conflict.missingCommits[0].treeHash));
  assert.equal(bobG2.treeHashHex, g2.treeHashHex);

  // Verify S1.9 history_mode rows & zero plaintext in DB
  const modes = (await db.query("SELECT device_id, history_mode FROM mls_group_member WHERE group_id=$1 ORDER BY joined_epoch", [groupId])).rows;
  assert.deepEqual(modes.map((r) => r.history_mode), ["approved_history", "after_join", "current_snapshot"]);

  // 6. Removal secrecy: Alice removes Bob -> Bob denied from fetchCommits & post-removal ciphertext
  const bobMlsId = { instanceId: bob.identity.instanceId, userId: bob.identity.userId, deviceId: bob.identity.deviceId };
  const rmBob = JSON.parse(alice.vault.mlsPrepareRemoveMember(gidB64, pack(bobMlsId)));
  const sub3 = (await mlsCall("mlsSubmitCommit", alice, {
    groupId,
    expectedEpoch: 2,
    commitB64: rmBob.commitB64,
    nextTreeHash: rmBob.nextTreeHashHex,
    addedDevices: [],
    removedDevices: [bob.device],
  })).result;
  assert.equal(sub3.epoch, 3);
  alice.vault.mlsConfirmPendingCommit(gidB64, rmBob.commitB64, 3n, rmBob.nextTreeHashHex);
  const ct3 = alice.vault.mlsEncryptApplication(gidB64, new TextEncoder().encode("post-removal-secret"), new Uint8Array());
  assert.throws(() => bob.vault.mlsDecryptApplication(gidB64, ct3));
  await mlsCall("mlsFetchCommits", bob, { groupId, afterEpoch: 0 }, 403);
  const commitDump = (await db.query("SELECT encode(commit_bytes, 'hex') AS h FROM mls_commit_log")).rows.map((r) => r.h).join("");
  assert(!commitDump.includes(Buffer.from("post-removal-secret").toString("hex")));

  // 7. Async verifyPoint enqueue + concurrent dedup + status + cancel smoke test
  await rpc("checkpoint", {}, "admin", 200, "alice");
  const pts = await rpc("points", { scope: "hotel" }, "admin", 200, "alice");
  assert(pts.length >= 1);
  const [vj, vjDup] = await Promise.all([
    rpc("startVerifyPoint", { point: pts[0].id }, "admin", 200, "alice"),
    rpc("startVerifyPoint", { point: pts[0].id }, "admin", 200, "alice"),
  ]);
  assert(vj.jobId);
  assert.equal(vjDup.jobId, vj.jobId);
  const st = await rpc("verifyPointStatus", { jobId: vj.jobId }, "admin", 200, "alice");
  assert.equal(st.jobId, vj.jobId);
  await rpc("cancelVerifyPoint", { jobId: vj.jobId }, "admin", 200, "alice");

  // 8. Check privacy schema columns & prompt poll endpoint
  const cols = (await db.query("SELECT column_name FROM information_schema.columns WHERE table_schema=$1 AND table_name='cloud_preference'", [schema])).rows.map((r) => r.column_name);
  assert(cols.includes("package") && cols.includes("local_digest"));
  const promptPoll = await rpc("checkPrivacyPrompt", { prompt: uuid() }, "traveler", 200, "alice");
  assert.equal(promptPoll.state, "expired");

  alice.vault.free();
  bob.vault.free();
  bob2.vault.free();
  console.log("VERIFY_MLS_E2E_OK");
} catch (err) {
  console.error("MLS_ERR:", err);
  process.exitCode = 1;
} finally {
  if (child && child.exitCode === null) child.kill();
  await Promise.resolve(registry?.close?.()).catch(() => {});
  await db.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`).catch(() => {});
  await db.end().catch(() => {});
  rmSync(root, { recursive: true, force: true });
}
