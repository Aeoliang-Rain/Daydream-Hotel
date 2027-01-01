import { personalSession } from "./checks/personal-confirmation.mjs";
// End-to-end integration test for RFC 9420 MLS /v2 control plane,
// HTTP 409 MLS_EPOCH_CONFLICT arbitration, KeyPackage exhaustion,
// role="local" enforcement, S1.9 historyMode separation, sync-key rotation,
// and async verifyPoint polling/cancellation against a live hotel + PostgreSQL.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import {
  createHash,
  createHmac,
  generateKeyPairSync,
  randomBytes,
  sign,
  randomUUID as uuid,
} from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
import pg from "pg";
import { testPort } from "./transfer/test-port.mjs";
import { mailboxChecks } from "./checks/verify-mls-mailbox.mjs";
import { pullCompleteEncryptedSync } from "./sdk/dist/privacy.js";
import { prepareEditionTerms, readyAccounts } from "./verify-legal.mjs";
import { fixtureSource, sourceFixture } from "./checks/verify-source.mjs";

const dbUrl = process.env.TEST_DATABASE_URL;
assert(
  dbUrl && /^postgres(?:ql)?:\/\/[^/]+@127\.0\.0\.1:\d+\/\w+$/.test(dbUrl),
  "TEST_DATABASE_URL required",
);
const hotelBin = resolve(process.env.HOTEL_BIN ?? process.argv[2] ?? "hotel");
const deviceDist = resolve(
  process.env.DEVICE_DIST ?? fileURLToPath(new URL("./device/dist/device", import.meta.url)),
);
const { default: init, DeviceVault } = await import(
  pathToFileURL(join(deviceDist, "device.js")).href
);
await init({ module_or_path: readFileSync(join(deviceDist, "device_bg.wasm")) });

const root = mkdtempSync(join(tmpdir(), "ddh-mls-"));
const instance = uuid();
const keys = Object.fromEntries(
  ["traveler", "admin", "studio"].map((k) => [k, randomBytes(32).toString("hex")]),
);
const syncKey = randomBytes(32).toString("base64url");
const visitKeyRaw = randomBytes(32);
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

async function rpc(
  command,
  data = {},
  product = "traveler",
  status = 200,
  subject = "alice",
  extra = {},
) {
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
      ...extra,
    }),
  });
  const text = await res.text();
  let value;
  if (text) {
    try {
      value = JSON.parse(text);
    } catch {
      if (res.ok) throw Error(`${command} returned invalid JSON: ${text.slice(0, 120)}`);
      value = {
        error:
          res.status === 408
            ? "REQUEST_TIMEOUT"
            : res.status === 502 || res.status === 503
              ? "UPSTREAM_UNAVAILABLE"
              : "REQUEST_FAILED",
      };
    }
  } else if (res.ok) {
    throw Error(`${command} returned empty 2xx body`);
  } else {
    value = {
      error:
        res.status === 408
          ? "REQUEST_TIMEOUT"
          : res.status === 502 || res.status === 503
            ? "UPSTREAM_UNAVAILABLE"
            : "REQUEST_FAILED",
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
      HOTEL_VISIT_KEY: visitKeyRaw.toString("base64url"),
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
    ready = await fetch(`${hotel}/ready`)
      .then((r) => r.ok)
      .catch(() => false);
    if (ready) break;
    await delay(100);
  }
  assert(ready, "hotel health timed out");

  // Seed admin/studio/travelers and courier protocol-5 dream (local layer "bridge" has secure flags)
  await registry.setup();
  await db.query(
    "insert into traveler(subject,name,operator,creator) values('alice','alice',true,true),('bob','bob',false,false),('outsider','outsider',false,false),('reviewer','reviewer',true,false)",
  );
  await readyAccounts(db, true);
  const pkg = JSON.parse(
    readFileSync(new URL("./fixtures/programs/courier/dream.json", import.meta.url), "utf8"),
  );
  const { packageManifestDigest: digest } = JSON.parse(
    readFileSync(new URL("./fixtures/programs/courier/dream.lock.json", import.meta.url), "utf8"),
  );
  const sourceURL = fixtureSource(db, "courier");
  const { id: dream } = await rpc(
    "create",
    { slug: "courier", title: "云上信使", summary: "MLS测试", category: "生活", source: sourceURL },
    "studio",
    200,
    "alice",
  );
  const revision = hash("courier").slice(0, 40);
  const sig = sign(
    null,
    Buffer.from(["ddh-program-v1", instance, dream, revision, sourceURL, digest].join("\n")),
    builder.privateKey,
  );
  await rpc("queue", { dream, revision }, "studio", 200, "alice");
  await db.query(
    "insert into edition(dream_id,digest,version,revision,sdk,manifest,signature) values($1,$2,$3,$4,5,$5,$6)",
    [dream, digest, pkg.version, revision, pkg, sig],
  );
  await db.query(
    "update build_job set status='verified',digest=$1 where dream_id=$2 and revision=$3",
    [digest, dream, revision],
  );
  await prepareEditionTerms(db);
  await rpc("publish", { dream, digest, policy: "compatible" }, "studio", 200, "alice");

  const baseCtx = {
    dream,
    digest,
    version: pkg.version,
    sdk: 5,
    protocolVersion: 5,
    hostSdkVersion: "0.6.0",
    manifestVersion: 1,
    source: "bridge",
  };

  async function enroll(subject, approver = undefined) {
    const login = await personalSession({
      hotel, instance, visitKey: visitKeyRaw,
      rpc: (name, data, product, status, who, _key, _push, interactive, _sequence, extra) =>
        rpc(name, data, product, status, who, { ...extra, interactive }),
    }, subject);
    const { id: user } = login.me;
    await rpc("allowProgram", { dream, digest, allow: ["localCompute"] }, "traveler", 200, subject);
    const { epoch } = await rpc("open", { ...baseCtx, source: "main" }, "traveler", 200, subject);
    const device = uuid();
    const vault = new DeviceVault(instance, user, device);
    const identity = JSON.parse(vault.publicIdentity());
    const proof = await login.call("beginDevice", { action: "enroll", signer: device, target: identity });
    await login.device(proof.nonce);
    const signature = vault.attest(pack(proof), "enroll", pack(identity), nowSec());
    const confirmed = await login.call("confirmDevice", { nonce: proof.nonce, signature });
    if (approver) {
      assert.equal(confirmed.state, "pending");
      const approveProof = await login.call("beginDevice", {
        action: "approve", signer: approver.device, target: identity,
      });
      await login.device(approveProof.nonce);
      const approveSig = approver.vault.attest(
        pack(approveProof),
        "approve",
        pack(identity),
        nowSec(),
      );
      const approved = await login.call("confirmDevice", {
        nonce: approveProof.nonce, signature: approveSig,
      });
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
    rpc(
      cmd,
      { ...ctx, source, mls: { deviceId: actor.device, ...payload } },
      "traveler",
      status,
      actor.subject,
    );

  // 1. Reject frontend role calling MLS directly
  await mlsCall(
    "mlsPublishKeyPackages",
    alice,
    { packagesB64: [JSON.parse(alice.vault.mlsGenerateKeyPackage()).packageB64] },
    403,
    "main",
  );

  // 2. Publish & atomic KeyPackage claim + exhaustion (409 MLS_KEY_PACKAGE_EXHAUSTED)
  const bobKp1 = JSON.parse(bob.vault.mlsGenerateKeyPackage());
  const pubBob = await mlsCall("mlsPublishKeyPackages", bob, { packagesB64: [bobKp1.packageB64] });
  assert.equal(pubBob.result.inserted, 1);
  assert.equal(pubBob.result.available, 1);
  // Only a live member of this dream can receive or request a one-use item.
  // Exercise ordinary permission transitions before the successful claim.
  const forBob = { targetDevice: bob.device };
  const pendingForBob = async () =>
    (await db.query(
      "SELECT id FROM mls_key_package WHERE device_id=$1 AND dream_id=$2 AND consumed_at IS NULL",
      [bob.device, dream],
    )).rows;
  const pendingBefore = await pendingForBob();
  assert.equal(pendingBefore.length, 1);
  await mlsCall("mlsClaimKeyPackage", alice, { ...forBob, dreamId: uuid() }, 403);
  await db.query("UPDATE traveler SET enabled=false WHERE id=$1", [bob.user]);
  await mlsCall("mlsClaimKeyPackage", alice, forBob, 403);
  await db.query("UPDATE traveler SET enabled=true WHERE id=$1", [bob.user]);
  await rpc("revoke", { dream, cap: "open" }, "traveler", 200, "bob");
  await mlsCall("mlsClaimKeyPackage", alice, forBob, 403);
  await rpc("allowProgram", { dream, digest, allow: ["localCompute"] }, "traveler", 200, "bob");
  await rpc("open", { ...baseCtx, source: "main" }, "traveler", 200, "bob");
  await rpc("revoke", { dream, cap: "localCompute" });
  await mlsCall("mlsClaimKeyPackage", alice, forBob, 403);
  await rpc("allowProgram", { dream, digest, allow: ["localCompute"] });
  assert.deepEqual(await pendingForBob(), pendingBefore);
  const claimed = (await mlsCall("mlsClaimKeyPackage", alice, { targetDevice: bob.device })).result;
  assert.equal(claimed.deviceId, bob.device);
  assert.equal(claimed.id, pendingBefore[0].id);
  const duplicate = await mlsCall("mlsPublishKeyPackages", bob, { packagesB64: [bobKp1.packageB64] });
  assert.equal(duplicate.result.inserted, 0);
  assert.deepEqual(await pendingForBob(), []);
  const exhausted = await mlsCall("mlsClaimKeyPackage", alice, { targetDevice: bob.device }, 409);
  assert.equal(exhausted.error, "MLS_KEY_PACKAGE_EXHAUSTED");

  // 3. Cross-dream / non-member KeyPackage claim denied
  const bob2Kp = JSON.parse(bob2.vault.mlsGenerateKeyPackage());
  await mlsCall("mlsPublishKeyPackages", bob2, { packagesB64: [bob2Kp.packageB64] });
  await rpc("me", {}, "traveler", 200, "outsider");
  await rpc(
    "mlsClaimKeyPackage",
    { ...ctx, mls: { deviceId: bob2.device, targetDevice: bob.device } },
    "traveler",
    403,
    "outsider",
  );

  // 4. Create group at epoch 0 & verify forward secrecy + S1.9 historyMode
  const groupId = uuid();
  const gidB64 = Buffer.from(groupId, "utf8").toString("base64");
  const g0 = JSON.parse(alice.vault.mlsCreateGroup(gidB64));
  const ct0 = alice.vault.mlsEncryptApplication(
    gidB64,
    new TextEncoder().encode("secret-before-bob"),
    new Uint8Array(),
  );
  const created = (await mlsCall("mlsCreateGroup", alice, { groupId, treeHash: g0.treeHashHex }))
    .result;
  assert.equal(created.epoch, 0);
  const mailbox = mailboxChecks({ mlsCall, alice, bob, bob2, groupId, gidB64, db });
  await mailbox.beforeBob();

  // Add Bob -> epoch 1 (historyMode: "after_join")
  const addBob = JSON.parse(alice.vault.mlsPrepareAddMember(gidB64, claimed.packageB64));
  const sub1 = (
    await mlsCall("mlsSubmitCommit", alice, {
      groupId,
      expectedEpoch: 0,
      commitB64: addBob.commitB64,
      nextTreeHash: addBob.nextTreeHashHex,
      addedDevices: [{ travelerId: bob.user, deviceId: bob.device, historyMode: "after_join" }],
      removedDevices: [],
      welcomeB64: addBob.welcomeB64,
    })
  ).result;
  assert.equal(sub1.epoch, 1);
  const g1 = JSON.parse(
    alice.vault.mlsConfirmPendingCommit(gidB64, addBob.commitB64, 1n, addBob.nextTreeHashHex),
  );

  // Bob fetches & acks Welcome: first denied while e2eeRead defaults to disabled,
  // then succeeds once admin enables e2eeRead policy; verify forward secrecy (cannot decrypt epoch 0)
  const deniedWelcome = await mlsCall("mlsFetchWelcomes", bob, {}, 403);
  assert.equal(deniedWelcome.error, "MLS_ACCESS_DENIED");
  const { revision: policyRev } = await rpc("sdkPolicy", {}, "admin", 200, "alice");
  await rpc(
    "setSdkPolicy",
    { revision: policyRev, cap: "e2eeRead", mode: "open", rules: [] },
    "admin",
    200,
    "alice",
  );
  const unapproved = await mlsCall("mlsFetchMessages", bob, { groupId, route: "mail" }, 403);
  assert.equal(unapproved.error, "READER_NOT_APPROVED");
  await rpc("trustReader", {
    revision: (await rpc("sdkPolicy", {}, "admin", 200, "alice")).revision,
    target: dream, digest, trusted: true, cap: "e2eeRead",
  }, "admin", 200, "alice");
  const welcomes = (await mlsCall("mlsFetchWelcomes", bob)).result.welcomes;
  assert.equal(welcomes.length, 1);
  const bobG1 = JSON.parse(bob.vault.mlsJoinFromWelcome(welcomes[0].welcomeB64, gidB64, 1n));
  assert.equal(bobG1.treeHashHex, g1.treeHashHex);
  assert.throws(() => bob.vault.mlsDecryptApplication(gidB64, ct0));
  await mlsCall("mlsAckWelcome", bob, { welcomeId: welcomes[0].id });
  assert.equal((await mlsCall("mlsFetchWelcomes", bob)).result.welcomes.length, 0);

  await mailbox.joinedBob();

  // 5. Concurrent commit conflict -> HTTP 409 MLS_EPOCH_CONFLICT with missingCommits
  const bobLoser = JSON.parse(bob.vault.mlsPrepareSelfUpdate(gidB64));
  const claimed2 = (await mlsCall("mlsClaimKeyPackage", alice, { targetDevice: bob2.device }))
    .result;
  const addBob2 = JSON.parse(alice.vault.mlsPrepareAddMember(gidB64, claimed2.packageB64));
  const sub2 = (
    await mlsCall("mlsSubmitCommit", alice, {
      groupId,
      expectedEpoch: 1,
      commitB64: addBob2.commitB64,
      nextTreeHash: addBob2.nextTreeHashHex,
      addedDevices: [
        { travelerId: bob2.user, deviceId: bob2.device, historyMode: "current_snapshot" },
      ],
      removedDevices: [],
      welcomeB64: addBob2.welcomeB64,
    })
  ).result;
  assert.equal(sub2.epoch, 2);
  const g2 = JSON.parse(
    alice.vault.mlsConfirmPendingCommit(gidB64, addBob2.commitB64, 2n, addBob2.nextTreeHashHex),
  );

  const conflict = await mlsCall(
    "mlsSubmitCommit",
    bob,
    {
      groupId,
      expectedEpoch: 1,
      commitB64: bobLoser.commitB64,
      nextTreeHash: bobLoser.nextTreeHashHex,
      addedDevices: [],
      removedDevices: [],
    },
    409,
  );
  assert.equal(conflict.error, "MLS_EPOCH_CONFLICT");
  assert.equal(conflict.currentEpoch, 2);
  assert.equal(conflict.missingCommits.length, 1);
  assert.equal(conflict.missingCommits[0].epoch, 2);
  // Discard losing commit, replay winning commit, converge treeHash
  bob.vault.mlsDiscardPendingCommit(gidB64, bobLoser.commitB64);
  const bobG2 = JSON.parse(
    bob.vault.mlsProcessCommit(
      gidB64,
      conflict.missingCommits[0].commitB64,
      conflict.missingCommits[0].treeHash,
    ),
  );
  assert.equal(bobG2.treeHashHex, g2.treeHashHex);

  await mailbox.joinedDevice();

  // Verify S1.9 history_mode rows & zero plaintext in DB
  const modes = (
    await db.query(
      "SELECT device_id, history_mode FROM mls_group_member WHERE group_id=$1 ORDER BY joined_epoch",
      [groupId],
    )
  ).rows;
  assert.deepEqual(
    modes.map((r) => r.history_mode),
    ["approved_history", "after_join", "current_snapshot"],
  );

  // 6. Removal secrecy: Alice removes Bob -> Bob denied from fetchCommits & post-removal ciphertext
  const bobMlsId = {
    instanceId: bob.identity.instanceId,
    userId: bob.identity.userId,
    deviceId: bob.identity.deviceId,
  };
  const rmBob = JSON.parse(alice.vault.mlsPrepareRemoveMember(gidB64, pack(bobMlsId)));
  const sub3 = (
    await mlsCall("mlsSubmitCommit", alice, {
      groupId,
      expectedEpoch: 2,
      commitB64: rmBob.commitB64,
      nextTreeHash: rmBob.nextTreeHashHex,
      addedDevices: [],
      removedDevices: [bob.device],
    })
  ).result;
  assert.equal(sub3.epoch, 3);
  alice.vault.mlsConfirmPendingCommit(gidB64, rmBob.commitB64, 3n, rmBob.nextTreeHashHex);
  const ct3 = alice.vault.mlsEncryptApplication(
    gidB64,
    new TextEncoder().encode("post-removal-secret"),
    new Uint8Array(),
  );
  assert.throws(() => bob.vault.mlsDecryptApplication(gidB64, ct3));
  await mlsCall("mlsFetchCommits", bob, { groupId, afterEpoch: 0 }, 403);
  await mailbox.removed();
  const commitDump = (
    await db.query("SELECT encode(commit_bytes, 'hex') AS h FROM mls_commit_log")
  ).rows
    .map((r) => r.h)
    .join("");
  assert(!commitDump.includes(Buffer.from("post-removal-secret").toString("hex")));

  // A hold prevents republication. It must not deny the installed group
  // access before a shortened deadline. The ordinary check and the actual
  // group operation use the same edition admission conditions.
  {
    const { stageProgram } = await import("./checks/program-fixture.mjs");
    const revised = structuredClone(pkg);
    revised.layers.main.label = "信使新版";
    const next = await stageProgram(
      { rpc, db, builder, instance },
      { dream, source: sourceURL, revision: hash("courier-release").slice(0, 40), pkg: revised },
    );
    await prepareEditionTerms(db);
    await rpc("publish", { dream, digest: next.digest, base: digest, policy: "compatible" }, "studio");
    const until = Number(nowSec()) + 5;
    const restriction = { dream, digest, base: next.digest, policy: "deadline", until };
    await rpc("restrictEdition", restriction, "admin");
    const groupCheck = (status = 200) =>
      mlsCall("mlsFetchCommits", alice, { groupId, afterEpoch: 2 }, status);
    const [normal, group] = await Promise.all([rpc("check", ctx), groupCheck()]);
    for (const reply of [normal, group]) {
      assert.equal(reply.state, "UPDATE_AVAILABLE");
      assert.equal(reply.target, next.digest);
      assert.equal(reply.deadline, until);
    }
    await new Promise((done) => setTimeout(done, Math.max(0, until * 1000 - Date.now() + 250)));
    assert.equal((await rpc("check", ctx, "traveler", 409)).error, "UPDATE_REQUIRED");
    assert.equal((await groupCheck(409)).error, "UPDATE_REQUIRED");
    await rpc("restrictEdition", { ...restriction, policy: "revoke" }, "admin");
    assert.equal((await rpc("check", ctx, "traveler", 410)).error, "VERSION_REVOKED");
    assert.equal((await groupCheck(410)).error, "VERSION_REVOKED");
  }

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
  const cols = (
    await db.query(
      "SELECT column_name FROM information_schema.columns WHERE table_schema=$1 AND table_name='cloud_preference'",
      [schema],
    )
  ).rows.map((r) => r.column_name);
  assert(cols.includes("package") && cols.includes("local_digest"));
  const promptPoll = await rpc("checkPrivacyPrompt", { prompt: uuid() }, "traveler", 200, "alice");
  assert.equal(promptPoll.state, "expired");

  // 9. Live auto-sync per-object key issuance, cross-object isolation, and forgetPrivacy rotation (V28 / S3.12)
  const sortedCanonical = (v) =>
    Array.isArray(v)
      ? v.map(sortedCanonical)
      : v && typeof v === "object"
        ? Object.fromEntries(
            Object.keys(v)
              .sort()
              .map((k) => [k, sortedCanonical(v[k])]),
          )
        : v;
  const syncSrc = Buffer.from("export function view(){return{title:'S',text:'T',actions:[]}}");
  const bridgeSrc = Buffer.from(
    "export function connect(){return{ready:true}}export function invoke(c){return{allow:true,call:c}}",
  );
  const syncPkg = {
    format: "daydream.dream/1",
    protocolVersion: 5,
    manifestVersion: 1,
    sdk: 5,
    sdkVersion: "0.6.0",
    version: "0.1.0",
    defaultFrontend: "main",
    layers: {
      main: {
        role: "frontend",
        version: "0.1.0",
        kind: "js",
        body: syncSrc.toString("base64url"),
        sha256: hash(syncSrc),
        interface: 1,
        requires: { bridge: 1 },
      },
      bridge: {
        role: "local",
        version: "0.1.0",
        kind: "js",
        body: bridgeSrc.toString("base64url"),
        sha256: hash(bridgeSrc),
        interface: 1,
        requires: {},
      },
    },
    actions: [],
    resources: [
      {
        id: "diary",
        kind: "database",
        location: "cloud",
        label: "旅途日记",
        access: "owner",
        encrypted: false,
        classification: "private",
        privacy: { purpose: "记录每日旅途见闻和同伴分享的游记", contents: ["日记正文", "游记标题"], revision: 1 },
        schema: {
          version: 1,
          kv: true,
          tables: {
            shared: { mode: "free", permission: "members" },
            notes: { columns: { title: { type: "text", required: true } } },
          },
        },
      },
      {
        id: "health",
        kind: "database",
        location: "cloud",
        label: "睡眠记录",
        access: "owner",
        encrypted: false,
        classification: "private",
        privacy: { purpose: "本人记录每日睡眠时长", contents: ["睡眠时长"], revision: 1 },
        schema: { version: 1, kv: true },
      },
      {
        id: "reviews",
        kind: "database",
        location: "cloud",
        label: "审核记录",
        access: "owner",
        encrypted: false,
        classification: "private",
        privacy: { purpose: "保存管理端的审核结果", contents: ["审核备注"], revision: 1 },
        schema: {
          version: 1,
          tables: { decisions: { permission: "admin", columns: { title: { type: "text" } } } },
        },
      },
      {
        id: "pwvault",
        kind: "database",
        location: "cloud",
        label: "密码日记仓",
        access: "owner",
        encrypted: true,
        encryption: "server_password_wrapped",
        classification: "ordinary",
      },
    ],
    requirements: {
      platforms: ["windows", "android", "web"],
      devices: ["desktop", "phone", "tablet"],
      windows: ["fullscreen", "split", "window"],
      orientation: ["portrait", "landscape"],
      inputAny: ["touch", "pointer", "pen"],
      minWidth: 240,
      minHeight: 240,
      preferredWidth: 720,
      preferredHeight: 600,
      required: [],
      optional: [],
      memoryMiB: 8,
    },
  };
  const syncPkgNoBody = {
    ...syncPkg,
    layers: Object.fromEntries(
      Object.entries(syncPkg.layers).map(([k, { body, ...meta }]) => [k, meta]),
    ),
  };
  const syncDigest = hash(JSON.stringify(sortedCanonical(syncPkgNoBody)));
  const syncSourceUrl = fixtureSource(db, "sync-e2e");
  const { id: syncDream } = await rpc(
    "create",
    {
      slug: "sync-e2e",
      title: "同步加密测试",
      summary: "V28测试",
      category: "生活",
      source: syncSourceUrl,
    },
    "studio",
    200,
    "alice",
  );
  const syncRev = hash("sync-e2e").slice(0, 40);
  const syncSig = sign(
    null,
    Buffer.from(
      ["ddh-program-v1", instance, syncDream, syncRev, syncSourceUrl, syncDigest].join("\n"),
    ),
    builder.privateKey,
  );
  await rpc("queue", { dream: syncDream, revision: syncRev }, "studio", 200, "alice");
  await db.query(
    "insert into edition(dream_id,digest,version,revision,sdk,manifest,signature) values($1,$2,$3,$4,5,$5,$6)",
    [syncDream, syncDigest, "0.1.0", syncRev, syncPkg, syncSig],
  );
  await db.query(
    "update build_job set status='verified',digest=$1 where dream_id=$2 and revision=$3",
    [syncDigest, syncDream, syncRev],
  );
  await prepareEditionTerms(db);
  await rpc(
    "publish",
    { dream: syncDream, digest: syncDigest, policy: "compatible" },
    "studio",
    200,
    "alice",
  );
  await rpc(
    "allowProgram",
    { dream: syncDream, digest: syncDigest, allow: ["localCompute", "read", "write"] },
    "traveler",
    200,
    "alice",
  );
  const syncCtx = {
    dream: syncDream,
    digest: syncDigest,
    version: "0.1.0",
    sdk: 5,
    protocolVersion: 5,
    hostSdkVersion: "0.6.0",
    manifestVersion: 1,
    source: "main",
  };
  const openedSync = await rpc("open", syncCtx, "traveler", 200, "alice");
  syncCtx.epoch = openedSync.epoch;

  // Establish interactive session with signed privacySession + v2 receipt granting cloudPrivacyRead
  const readyInfo = await (await fetch(`${hotel}/ready`)).json();
  const legal = {
    issue: readyInfo.legal.digest,
    accepted: readyInfo.legal.agreementDigest,
    informed: readyInfo.legal.privacyDigest,
  };
  const syncLogin = async (subject = "alice") => {
    const visitOp = randomBytes(32).toString("hex");
    const issuedSec = Math.floor(Date.now() / 1000);
    const issuedMs = Date.now();
    const origin = "https://identity.example.test";
    const privacyProof = createHmac("sha256", visitKeyRaw)
      .update(
        JSON.stringify([
          "ddh-cloud-privacy-v1",
          "login",
          [instance, "traveler", visitOp, "external", origin, false, issuedSec, "test-host"],
        ]),
      )
      .digest("base64url");
    const perms = "cloudPrivacyRead";
    const permsB64 = Buffer.from(perms, "utf8").toString("base64url");
    const v2Mac = createHmac("sha256", visitKeyRaw)
      .update(`ddh.visit/2.${issuedMs}.${visitOp}..custom.${perms}`)
      .digest("base64url");
    const visitReceipt = `v2.${issuedMs}.custom.${permsB64}.${v2Mac}`;
    const visitExpires = issuedSec + 3600;
    const privacySession = {
      issued: issuedSec,
      expires: visitExpires,
      mode: "external",
      operation: visitOp,
      proof: privacyProof,
      web: false,
      client: "test-host",
      revision: readyInfo.loginRevision,
      origin,
      transport: "direct",
    };
    const visitExtra = {
      interactive: true,
      confirmedLogin: true,
      visit: visitOp,
      visitReceipt,
      visitExpires,
      privacySession,
    };
    const meWithV2 = await rpc("me", { legal }, "traveler", 200, subject, visitExtra);
    assert.equal(meWithV2.loginChoices.preset, "custom");
    assert.equal(meWithV2.loginChoices.cloudPrivacy, true);
    assert.deepEqual(meWithV2.loginChoices.cloudAllowed, ["cloudPrivacyRead"]);
    return { visit: visitOp, privacySession };
  };
  const { visit: visitOp, privacySession } = await syncLogin();

  const runRes = await rpc("startPrivacyRun", syncCtx, "traveler", 200, "alice", {
    visit: visitOp,
    privacySession,
  });
  // Client A writes REAL business records into BOTH private cloud DBs (diary & health)
  await rpc(
    "privacyRead",
    {
      ...syncCtx,
      run: runRes.run,
      request: uuid(),
      resource: "diary",
      operation: {
        kind: "commit",
        request: uuid(),
        actions: [{ kind: "kvSet", key: "day1", value: "sunny-diary-secret" }],
      },
    },
    "traveler",
    200,
    "alice",
    { visit: visitOp, privacySession },
  );
  await rpc(
    "privacyRead",
    {
      ...syncCtx,
      run: runRes.run,
      request: uuid(),
      resource: "health",
      operation: {
        kind: "commit",
        request: uuid(),
        actions: [{ kind: "kvSet", key: "day1", value: "sleep-8h-secret" }],
      },
    },
    "traveler",
    200,
    "alice",
    { visit: visitOp, privacySession },
  );

  // A live signed login is needed even for a silent ciphertext-only sync.
  await rpc("syncPull", syncCtx, "traveler", 403, "alice");
  const pulledV1 = await rpc("syncPull", syncCtx, "traveler", 200, "alice", {
    visit: visitOp, privacySession,
  });
  const pulledJsonV1 = JSON.stringify(pulledV1);
  assert(
    !pulledJsonV1.includes("sunny-diary-secret"),
    "syncPull must never expose diary plaintext",
  );
  assert(!pulledJsonV1.includes("sleep-8h-secret"), "syncPull must never expose health plaintext");
  assert(!pulledJsonV1.includes("keyB64"), "syncPull must never release sync keys");
  const pulledDiaryV1 = pulledV1.objects.find((o) => o.resource === "diary");
  const pulledHealthV1 = pulledV1.objects.find((o) => o.resource === "health");
  assert.equal(pulledDiaryV1?.keyVersion, 1);
  assert.equal(pulledHealthV1?.keyVersion, 1);
  assert.equal(pulledDiaryV1.items.length, 1);
  assert.equal(pulledHealthV1.items.length, 1);
  // Password-wrapped resource must NEVER appear in server-side plaintext syncPull
  assert(!pulledV1.objects.some((o) => o.resource === "pwvault"));

  // Consent-gated privacyRead releases per-object syncKey with objectId + localDigest + mode + version
  const readDiary = await rpc(
    "privacyRead",
    {
      ...syncCtx,
      run: runRes.run,
      request: uuid(),
      resource: "diary",
      operation: { kind: "kvGet", key: "day1" },
    },
    "traveler",
    200,
    "alice",
    { visit: visitOp, privacySession },
  );
  assert.equal(readDiary.state, "approved");
  assert.equal(readDiary.syncKey?.version, 1);
  assert.equal(readDiary.syncKey?.objectId, pulledDiaryV1.objectId);
  assert.equal(typeof readDiary.syncKey?.localDigest, "string");
  assert.equal(typeof readDiary.syncKey?.keyB64, "string");

  const readHealth = await rpc(
    "privacyRead",
    {
      ...syncCtx,
      run: runRes.run,
      request: uuid(),
      resource: "health",
      operation: { kind: "kvGet", key: "day1" },
    },
    "traveler",
    200,
    "alice",
    { visit: visitOp, privacySession },
  );
  assert.equal(readHealth.state, "approved");
  assert.equal(readHealth.syncKey?.version, 1);
  assert.equal(readHealth.syncKey?.objectId, pulledHealthV1.objectId);
  assert.notEqual(readDiary.syncKey.keyB64, readHealth.syncKey.keyB64);

  const diaryObjId = pulledDiaryV1.objectId;
  const healthObjId = pulledHealthV1.objectId;
  assert.notEqual(diaryObjId, healthObjId);

  const diaryKeyV1 = new Uint8Array(Buffer.from(readDiary.syncKey.keyB64, "base64"));
  const healthKeyV1 = new Uint8Array(Buffer.from(readHealth.syncKey.keyB64, "base64"));
  // Expected identity comes from the authenticated actor, approved access and
  // the committed fixture revision. Do not read it out of the incoming packet.
  const expectedDiary = async (itemId, keyVersion) => {
    const { rows } = await db.query(
      `SELECT j.change_id FROM managed_item m JOIN journal j
       ON j.k=m.ledger AND j.traveler_id=m.owner AND j.dream_id=m.dream
       WHERE m.owner=$1 AND m.dream=$2 AND m.resource='diary' AND m.alias=$3
       ORDER BY j.change_id DESC LIMIT 1`,
      [alice.user, syncDream, itemId],
    );
    assert.equal(rows.length, 1);
    return JSON.stringify({
      instanceId: instance, userId: alice.user, dreamId: syncDream,
      objectId: readDiary.syncKey.objectId, keyVersion, itemId,
      revision: Number(rows[0].change_id),
    });
  };
  const day1Scope = await expectedDiary("day1", readDiary.syncKey.version);
  // Decrypt SERVER-SEALED syncPull ciphertext for diary using diary's syncKey!
  const openedDiaryV1 = JSON.parse(
    new TextDecoder().decode(
      alice.vault.syncOpenItem(diaryKeyV1, JSON.stringify(pulledDiaryV1.items[0]), day1Scope),
    ),
  );
  assert.equal(openedDiaryV1.value, "sunny-diary-secret");
  // Object B key must NEVER decrypt Object A's server-sealed ciphertext!
  assert.throws(() =>
    alice.vault.syncOpenItem(healthKeyV1, JSON.stringify(pulledDiaryV1.items[0]), day1Scope),
  );
  // Object A key must NEVER decrypt Object B's server-sealed ciphertext!
  assert.throws(() =>
    alice.vault.syncOpenItem(diaryKeyV1, JSON.stringify(pulledHealthV1.items[0]), day1Scope),
  );
  // Tampered server-sealed ciphertext must fail authentication!
  const tamperedPkt = structuredClone(pulledDiaryV1.items[0]);
  tamperedPkt.ciphertextB64 = Buffer.from("tampered-ciphertext-bytes").toString("base64");
  assert.throws(() => alice.vault.syncOpenItem(diaryKeyV1, JSON.stringify(tamperedPkt), day1Scope));

  // forgetPrivacy rotates sync key version to v2 and signals discardSyncKey: true
  const forgot = await rpc("forgetPrivacy", { object: diaryObjId }, "traveler", 200, "alice");
  assert.equal(forgot.cleared, true);
  assert.equal(forgot.discardSyncKey, true);
  assert.equal(forgot.objectId, diaryObjId);
  assert.equal(forgot.syncKeyVersion, 2);

  // Subsequent server syncPull seals diary under keyVersion=2; old v1 key CANNOT decrypt it!
  await rpc(
    "privacyRead",
    {
      ...syncCtx,
      run: runRes.run,
      request: uuid(),
      resource: "diary",
      operation: {
        kind: "commit",
        request: uuid(),
        actions: [{ kind: "kvSet", key: "day2", value: "after-rotate-secret" }],
      },
    },
    "traveler",
    200,
    "alice",
    { visit: visitOp, privacySession },
  );
  const pulledV2 = await rpc(
    "syncPull",
    { ...syncCtx, resource: "diary" },
    "traveler",
    200,
    "alice",
    { visit: visitOp, privacySession },
  );
  assert.equal(pulledV2.objects.length, 1);
  assert.equal(pulledV2.objects[0].keyVersion, 2);
  const v2Day2Pkt = pulledV2.objects[0].items.find((p) => p.scope.itemId === "day2");
  assert(v2Day2Pkt, "day2 must be sealed under v2");
  const day2Scope = await expectedDiary("day2", forgot.syncKeyVersion);
  assert.throws(() => alice.vault.syncOpenItem(diaryKeyV1, JSON.stringify(v2Day2Pkt), day2Scope));

  // Fresh consent releases v2 key which decrypts v2 server-sealed ciphertext!
  const readDiaryV2 = await rpc(
    "privacyRead",
    {
      ...syncCtx,
      run: runRes.run,
      request: uuid(),
      resource: "diary",
      operation: { kind: "kvGet", key: "day2" },
    },
    "traveler",
    200,
    "alice",
    { visit: visitOp, privacySession },
  );
  assert.equal(readDiaryV2.state, "approved");
  assert.equal(readDiaryV2.syncKey?.version, 2);
  assert.notEqual(readDiaryV2.syncKey.keyB64, readDiary.syncKey.keyB64);
  const diaryKeyV2 = new Uint8Array(Buffer.from(readDiaryV2.syncKey.keyB64, "base64"));
  assert.throws(() => alice.vault.syncOpenItem(diaryKeyV2, JSON.stringify(v2Day2Pkt), day1Scope));
  const openedDiaryV2 = JSON.parse(
    new TextDecoder().decode(alice.vault.syncOpenItem(diaryKeyV2, JSON.stringify(v2Day2Pkt), day2Scope)),
  );
  assert.equal(openedDiaryV2.value, "after-rotate-secret");

  // Step #10: V44 real server_password_wrapped dream storage lifecycle
  // 10a. Catalog flags passwordWrapped: true
  const cat = await rpc("catalog", {}, "traveler", 200, "alice");
  const syncCatalogEntry = cat.find((e) => e.id === syncDream);
  assert.equal(syncCatalogEntry?.manifest?.passwordWrapped, true);
  // 10b. Cloud records direct read on server_password_wrapped returns 403 PASSWORD_WRAPPED_UNREADABLE
  const pwDirect = await rpc(
    "records",
    { ...syncCtx, resource: "pwvault", operation: { kind: "kvGet", key: "k" } },
    "traveler",
    403,
    "alice",
  );
  assert.equal(pwDirect.error, "PASSWORD_WRAPPED_UNREADABLE");
  // 10c. Seal payload via Argon2id passwordSealPayload -> store through vaultPrepare + vaultPut
  const pwItemId = uuid();
  const pwRevId = uuid();
  const pwPrep = await rpc(
    "privacyRead",
    {
      ...syncCtx,
      run: runRes.run,
      request: uuid(),
      resource: "pwvault",
      operation: { command: "vaultPrepare", device: alice.device, item: pwItemId, parent: null },
    },
    "traveler",
    200,
    "alice",
    { visit: visitOp, privacySession },
  );
  assert.equal(pwPrep.state, "approved");
  assert.equal(pwPrep.security?.cloudFunctionReadable, false);
  assert.equal(pwPrep.security?.backupDecryptable, false);
  const pwScope = JSON.stringify({
    instanceId: instance,
    userId: alice.user,
    dreamId: syncDream,
    resourceId: "pwvault",
    location: "cloud",
    keyVersion: 1,
  });
  const pwSealed = alice.vault.passwordSealPayload(
    new TextEncoder().encode("v44-e2e-passphrase"),
    pwScope,
    new TextEncoder().encode(JSON.stringify({ secret: "v44-real-cloud-vault-body" })),
  );
  assert(!pwSealed.includes("v44-real-cloud-vault-body"));
  const storageScope = {
    instance,
    owner: alice.user,
    app: syncDream,
    resource: "pwvault",
    location: "cloud",
    kind: "database",
    item: pwItemId,
    revision: pwRevId,
    parent: null,
    epoch: String(syncCtx.epoch),
    file: null,
    checksum: null,
  };
  const outerPacket = JSON.parse(
    alice.vault.storageSeal(
      JSON.stringify(storageScope),
      JSON.stringify(pwPrep.value.targets),
      pwSealed,
    ),
  );
  const pwPut = await rpc(
    "privacyRead",
    {
      ...syncCtx,
      run: runRes.run,
      request: uuid(),
      resource: "pwvault",
      operation: { command: "vaultPut", device: alice.device, item: pwItemId, packet: outerPacket },
    },
    "traveler",
    200,
    "alice",
    { visit: visitOp, privacySession },
  );
  assert.equal(pwPut.value.revision, pwRevId);
  // Raw database record_blob contains zero plaintext (backup unreadable without password)
  const rawBlobs = (await db.query("SELECT encode(payload, 'escape') AS txt FROM record_blob"))
    .rows;
  assert(!rawBlobs.some((r) => r.txt.includes("v44-real-cloud-vault-body")));
  // Read back via vaultGet + storageOpen + passwordOpenPayload (wrong password fails; correct succeeds)
  const pwGet = await rpc(
    "privacyRead",
    {
      ...syncCtx,
      run: runRes.run,
      request: uuid(),
      resource: "pwvault",
      operation: { command: "vaultGet", device: alice.device, item: pwItemId },
    },
    "traveler",
    200,
    "alice",
    { visit: visitOp, privacySession },
  );
  const recoveredOuter = alice.vault.storageOpen(
    JSON.stringify(storageScope),
    JSON.stringify(pwGet.value.delivery),
  );
  assert.equal(JSON.parse(recoveredOuter).format, "daydream.pwstorage/1");
  assert.throws(() =>
    alice.vault.passwordOpenPayload(
      new TextEncoder().encode("wrong-pass"),
      recoveredOuter,
      pwScope,
    ),
  );
  const recoveredInner = JSON.parse(
    new TextDecoder().decode(
      alice.vault.passwordOpenPayload(
        new TextEncoder().encode("v44-e2e-passphrase"),
        recoveredOuter,
        pwScope,
      ),
    ),
  );
  assert.equal(recoveredInner.secret, "v44-real-cloud-vault-body");

  // Ordinary package consent is reversible. An isolated read after restoring
  // the approved package must still honor the requested object scope.
  const syncAuth = { visit: visitOp, privacySession };
  const syncRequest = { ...syncCtx, resource: "diary" };
  const readDay = (auth, run, status) => rpc("privacyRead", {
    ...syncRequest, run, request: uuid(), operation: { kind: "kvGet", key: "day2" },
  }, "traveler", status, "alice", auth);
  const expectDenied = async (auth, run, reason) => {
    const pull = await rpc("syncPull", syncRequest, "traveler", 403, "alice", auth);
    const read = await readDay(auth, run, 403);
    for (const reply of [pull, read]) {
      assert.equal(reply.error, reason);
      assert(!("objects" in reply || "value" in reply || "syncKey" in reply));
    }
  };
  assert.equal(readDiaryV2.value.value, openedDiaryV2.value);
  // Expire only a separate disposable login, leaving the main session live
  // for the independent grant withdrawal and processing restriction checks.
  const shortVisit = await syncLogin();
  const shortRun = await rpc("startPrivacyRun", syncCtx, "traveler", 200, "alice", shortVisit);
  assert.equal((await readDay(shortVisit, shortRun.run, 200)).value.value, openedDiaryV2.value);
  assert.equal((await db.query(
    "UPDATE cloud_login SET expires=clock_timestamp()-interval '1 second' WHERE actor=$1 AND operation=$2",
    [alice.user, shortVisit.visit],
  )).rowCount, 1);
  await expectDenied(shortVisit, shortRun.run, "PRIVACY_LOGIN_REQUIRED");
  await rpc("revoke", { dream: syncDream, cap: "read" });
  await expectDenied(syncAuth, runRes.run, "CONSENT_REQUIRED");
  await rpc("allowProgram", {
    dream: syncDream,
    digest: syncDigest,
    allow: ["localCompute", "read", "write"],
  });
  const resumed = await rpc("syncPull", syncRequest, "traveler", 200, "alice", syncAuth);
  assert.deepEqual(resumed.objects.map((item) => item.resource), ["diary"]);
  assert(!resumed.objects.some((item) => "keyB64" in item));
  assert(resumed.objects[0].items.some((item) => item.scope.itemId === "day2"));
  const freshRun = await rpc("startPrivacyRun", syncCtx, "traveler", 200, "alice", syncAuth);
  const freshRead = await readDay(syncAuth, freshRun.run, 200);
  assert.equal(freshRead.state, "approved");
  assert.equal(freshRead.value.value, openedDiaryV2.value);
  assert.equal(freshRead.syncKey.objectId, resumed.objects[0].objectId);
  assert.equal(freshRead.syncKey.version, resumed.objects[0].keyVersion);

  // Two real pages and one explicit authorization cover one whole object.
  for (let i = 0; i < 127; i += 16) {
    const actions = Array.from({ length: Math.min(16, 127 - i) }, (_, j) => ({
      kind: "kvSet", key: "day" + (i + j + 3), value: "diary-" + (i + j + 3),
    }));
    await rpc("privacyRead", {
      ...syncRequest, run: freshRun.run, request: uuid(),
      operation: { kind: "commit", request: uuid(), actions },
    }, "traveler", 200, "alice", syncAuth);
  }
  const sizes = [];
  const complete = await pullCompleteEncryptedSync(async (command, data) => {
    const page = await rpc(command, data, "traveler", 200, "alice", syncAuth);
    assert(!JSON.stringify(page).includes("sunny-diary-secret"));
    sizes.push(page.objects[0].items.length);
    return page;
  }, syncCtx, "diary");
  assert.deepEqual(sizes, [128, 1]);
  const authorization = await rpc("privacyRead", {
    ...syncRequest, run: freshRun.run, request: uuid(), operation: {kind:"authorizeCacheRead"},
  }, "traveler", 200, "alice", syncAuth);
  assert.deepEqual(authorization.value, { authorized: true });
  const key = new Uint8Array(Buffer.from(authorization.syncKey.keyB64, "base64"));
  const rows = new Set();
  for (const packet of complete.objects[0].items) {
    const raw = alice.vault.syncOpenItem(key, pack(packet), pack(packet.scope));
    const row = JSON.parse(new TextDecoder().decode(raw));
    rows.add(packet.scope.itemId);
    if (packet.scope.itemId === "day129") assert.equal(row.value, "diary-129");
  }
  key.fill(0);
  assert.equal(rows.size, 129);
  assert(rows.has("day1") && rows.has("day129"));

  // A private database uses one object key for KV, strict and free tables.
  // Recheck it on every page and key release, including a live running grant.
  {
    const read = (operation, status = 200, resource = "diary") =>
      rpc("privacyRead", {
        ...syncCtx, resource, run: freshRun.run, request: uuid(), operation,
      }, "traveler", status, "alice", syncAuth);
    const page = (args, status = 200) =>
      rpc("syncPull", args, "traveler", status, "alice", syncAuth);
    const pull = (resource) => pullCompleteEncryptedSync(
      (_, data) => page(data), syncCtx, resource,
    );
    const create = (table, title) => ({ kind: "create", table, values: { title } });
    const batch = (...actions) => ({ kind: "commit", request: uuid(), actions });
    const list = (table) => ({ kind: "list", selection: { table } });
    const getKey = { kind: "authorizeCacheRead" };
    const refused = (reply, code) => {
      assert.equal(reply.error, code);
      assert(!("value" in reply || "objects" in reply || "syncKey" in reply));
    };
    const mine = await read(batch(create("shared", "alice"), create("notes", "local title")));
    await rpc("allowProgram", {
      dream: syncDream, digest: syncDigest, allow: ["localCompute", "read", "write"],
    }, "traveler", 200, "bob");
    await rpc("open", syncCtx, "traveler", 200, "bob");
    const partner = await syncLogin("bob");
    const bobRun = await rpc("startPrivacyRun", syncCtx, "traveler", 200, "bob", partner);
    const theirs = await rpc("privacyRead", {
      ...syncRequest, run: bobRun.run, request: uuid(), operation: batch(create("shared", "bob")),
    }, "traveler", 200, "bob", partner);
    const both = await read(list("shared"));
    assert.deepEqual(both.value.rows.map((row) => row.values.title).sort(), ["alice", "bob"]);
    const saved = await pull("diary");
    const items = saved.objects[0].items.map(({ scope }) => scope.itemId);
    assert.equal(items.length, 131);
    assert(items.includes("shared/" + mine.value.changes[0].id));
    assert(items.includes("notes/" + mine.value.changes[1].id));
    assert(!items.includes("shared/" + theirs.value.changes[0].id));
    const issued = await read(getKey);
    assert.equal(issued.syncKey.version, saved.objects[0].keyVersion);
    refused(await read(getKey, 403, "reviews"), "RECORD_DENIED");
    refused(await page({ ...syncCtx, resource: "reviews" }, 403), "RECORD_DENIED");

    const first = await page(syncRequest);
    const allFirst = await page(syncCtx);
    assert(first.nextCursor && allFirst.nextCursor);
    const continuation = { ...syncRequest, cursor: first.nextCursor };
    const prior = await rpc("recordPolicy", {}, "admin");
    const modes = ["strict"];
    const preview = await rpc("recordPolicy", { modes }, "admin");
    assert(preview.databases.some((d) => d.dream === syncDream && d.resource === "diary"));
    const restricted = await rpc("setRecordPolicy", {
      ...prior, modes, confirmAffected: preview.affected,
    }, "admin");
    refused(await read(list("shared"), 403), "TABLE_MODE_DISABLED");
    refused(await page(syncRequest, 403), "TABLE_MODE_DISABLED");
    refused(await page(continuation, 403), "TABLE_MODE_DISABLED");
    refused(await page({ ...syncCtx, cursor: allFirst.nextCursor }, 409), "PRIVACY_CONTEXT_CHANGED");
    refused(await read(getKey, 403), "TABLE_MODE_DISABLED");

    const strict = await read(list("notes"));
    const kv = await read({ kind: "kvGet", key: "day1" });
    assert.equal(strict.value.rows[0].values.title, "local title");
    assert.equal(kv.value.value, "sunny-diary-secret");
    for (const allowed of [strict, kv]) {
      assert(!("syncKey" in allowed));
      assert.equal(allowed.discardSyncKey, true);
      assert.equal(allowed.objectId, diaryObjId);
      assert.equal(allowed.syncPaused, "TABLE_MODE_DISABLED");
    }
    const remaining = await pull();
    assert.deepEqual(remaining.objects.map((o) => o.resource), ["health"]);
    assert.deepEqual(remaining.paused.map((o) => [o.resource, o.error]), [
      ["diary", "TABLE_MODE_DISABLED"], ["reviews", "RECORD_DENIED"],
    ]);
    assert.equal((await read(getKey, 200, "health")).syncKey.version, remaining.objects[0].keyVersion);
    const activeKeys = async () => (await db.query(
      "SELECT 1 FROM sync_object_key WHERE object_id=$1 AND revoked_at IS NULL",
      [diaryObjId],
    )).rowCount;
    assert.equal(await activeKeys(), 0);

    const limited = await rpc("setRecordPolicy", {
      ...prior, revision: restricted.revision, perMinute: 0,
    }, "admin");
    refused(await read(list("shared"), 429), "RECORD_RATE_LIMIT");
    refused(await page(syncRequest, 429), "RECORD_RATE_LIMIT");
    refused(await page(continuation, 429), "RECORD_RATE_LIMIT");
    refused(await read(getKey, 429), "RECORD_RATE_LIMIT");
    assert(!("syncKey" in await read({ kind: "limits" })));
    assert.equal(await activeKeys(), 0);

    await rpc("setRecordPolicy", { ...prior, revision: limited.revision }, "admin");
    const refreshed = await pull("diary");
    const current = await read(getKey);
    assert.equal(current.syncKey.version, refreshed.objects[0].keyVersion);
    assert(current.syncKey.version > issued.syncKey.version);
    assert.notEqual(current.syncKey.keyB64, issued.syncKey.keyB64);
    const packet = saved.objects[0].items[0];
    const newKey = new Uint8Array(Buffer.from(current.syncKey.keyB64, "base64"));
    assert.throws(() => alice.vault.syncOpenItem(newKey, pack(packet), pack(packet.scope)));
    newKey.fill(0);
    console.log("PASS private sync owner scope, policy pause, continuation, retired keys and quotas");
  }

  // Per-capability v2 revocation
  await rpc("closeLoginChoice", { scope: "cloudPrivacyRead" }, "traveler", 200, "alice", {
    visit: visitOp,
  });
  const meAfterRevoke = await rpc("me", {}, "traveler", 200, "alice", { visit: visitOp });
  assert.equal(meAfterRevoke.loginChoices.cloudPrivacy, false);

  // A processing restriction is a separate append-only rights decision.
  // Do not manufacture a release by deleting or modifying the history.
  const rightsReview = (body) => rpc("legalRights", body, "admin", 200, "reviewer");
  const { id: restriction } = await rpc("legalRights", {
    op: "request", kind: "restrict", confirm: "restrict", reason: "Synthetic request",
  });
  await rightsReview({ op: "verify", id: restriction, revision: 1, response: "Checked" });
  const liveAccess = async () =>
    (await db.query(
      "SELECT EXISTS(SELECT FROM cloud_login WHERE actor=$1 AND operation=$2 AND NOT ended) AS active, " +
      "EXISTS(SELECT FROM program_grant WHERE traveler_id=$1 AND dream_id=$3 AND cap='read') AS approved",
      [alice.user, visitOp, syncDream],
    )).rows[0];
  assert.deepEqual(await liveAccess(), { active: true, approved: true });
  await rightsReview({
    op: "complete", confirm: "restrict", id: restriction, revision: 2, response: "Limited",
  });
  assert.deepEqual(await liveAccess(), { active: false, approved: false });
  await expectDenied(syncAuth, freshRun.run, "PROCESSING_LIMITED");
  const regrant = await rpc("allowProgram", {
    dream: syncDream, digest: syncDigest, allow: ["localCompute", "read", "write"],
  }, "traveler", 403, "alice");
  assert.equal(regrant.error, "PROCESSING_LIMITED");
  assert.deepEqual(await liveAccess(), { active: false, approved: false });
  assert.ok((await rpc("legalRights", { op: "list" })).some((row) =>
    row.id === restriction && row.status === "limited"));
  console.log("PASS live recipient, scoped regrant and processing restriction");
  console.log("PASS same-object ordinary read and sync on grant, expiry, revocation, regrant and restriction");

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
