// Run only on a dedicated, disposable PostgreSQL cluster. No existing
// database is selected for writes, no credentials are printed.
import { strict as assert } from "node:assert";
import { fork, spawn, spawnSync } from "node:child_process";
import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  sign,
  randomUUID as uuid,
} from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { setTimeout as pause } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { folderSession, recoveryProgram, verifyHealthyPoint } from "../checks/check-files.mjs";
import { stageProgram } from "../checks/program-fixture.mjs";
import { fixtureSource, sourceFixture } from "../checks/verify-source.mjs";
import { prepareEditionTerms, readyAccounts } from "../verify-legal.mjs";
import { retimePoint } from "./check-points.mjs";
import { checkManagedRoom, seedManagedRoom } from "./managed-room.mjs";
import { assetsForProfiles, profiles, tables, verifyProfiles } from "./profile-fixture.mjs";
import { testPort } from "./test-port.mjs";

const { TRANSFER_TEST_URL: base, TRANSFER_TEST_DISPOSABLE } = process.env;
assert.equal(TRANSFER_TEST_DISPOSABLE, "isolated");
assert.match(base, /^postgres(?:ql)?:\/\/[^/]+@127\.0\.0\.1:\d+\/postgres$/);
const work = mkdtempSync(join(tmpdir(), "transfer-"));
const root = resolve(process.argv[2]);
const executable = resolve(
  process.env.TRANSFER_TEST_HOTEL ??
    join(dirname(root), process.platform === "win32" ? "hotel.exe" : "hotel"),
);
assert(existsSync(executable), "The matching hotel binary is required for backup and takeover");
let inventory;
let release;
let fileId;
let softwareVersion;
const now = () => Math.floor(Date.now() / 1000);
const read = (p) => JSON.parse(readFileSync(p, "utf8"));
const save = (p, v) =>
  writeFileSync(p, typeof v === "string" || Buffer.isBuffer(v) ? v : JSON.stringify(v), {
    mode: 0o600,
  });
const hash = (v) => createHash("sha256").update(v).digest("hex");
const instance = uuid();
const studioKey = randomBytes(32);
const actor = uuid();
const reviewRevision = uuid();
const memberAlias = uuid();
let dream;
const target = uuid();
const funding = uuid();
const awardRequest = uuid();
const charges = [uuid(), uuid()];
const prefix = `test_${randomBytes(5).toString("hex")}`;
const schema = `restore_${randomBytes(6).toString("hex")}`;
const key = join(work, "keys");
const assets = join(work, "input");
const archive = join(work, "export");
const secondary = join(work, "export2");
const config = join(work, "operation.json");
const permit = join(work, "permit.json");
const witness = join(work, "witness.json");
const application = join(assets, "runtime");
const clients = [];
const pgClient = async (url) => {
  const db = new pg.Client({ connectionString: url });
  await db.connect();
  clients.push(db);
  return db;
};
const input = {
  hotel: { schema: "public" },
  rauthy: { schema: "public", persistent: ["people"], transient: ["sessions"] },
};
const services = process.env.TRANSFER_SERVICE_PROFILES === "1";
if (services) {
  for (const [name, profile] of Object.entries(profiles))
    input[name] = { schema: "public", profile };
}
const forgeHook = services ? process.execPath : undefined;
const common = {
  permit,
  instance,
  package: archive,
  authority: join(key, "source.pub"),
  recovery: join(key, "recovery.key"),
};
const policyFile = join(work, "transfer-policy.json");
const policy = {
  enabled: true,
  instance,
  target,
  epoch: uuid(),
  scopes: ["backup", "serve", "witness", "restore", "verify"],
};
function approve(scope, extra = {}) {
  const p = {
    epoch: policy.epoch,
    generation: uuid(),
    actor,
    scope,
    instance,
    issuedAt: now(),
    expiresAt: now() + 600,
    enabled: true,
    ...extra,
  };
  save(permit, p);
  return p;
}
function run(scope, env, expected = "", path = config) {
  const result = spawnSync(root, [scope, scope === "keygen" ? key : path], {
    env,
    cwd: work,
    encoding: "utf8",
    timeout: 120000,
    windowsHide: true,
  });
  if (expected) {
    assert.notEqual(result.status, 0, `unexpected success ${scope}`);
    assert.match(result.stderr, new RegExp(expected));
    return {};
  }
  assert.equal(result.status, 0, `${scope} failed ${result.stderr}`);
  return JSON.parse(result.stdout);
}
const using = async (baseUrl, name, empty) => {
  const env = {
    ...process.env,
    FILE_BACKEND: "local",
    FILE_ROOT: join(work, name),
    FILE_RESERVE_BYTES: "0",
    FILE_RESERVE_PERCENT: "0",
    FILE_WARNING_PERCENT: "1",
  };
  mkdirSync(env.FILE_ROOT);
  save(join(env.FILE_ROOT, "daydream.volume"), instance);
  const clients = {};
  const conn = await pgClient(baseUrl);
  for (const scope of Object.keys(input)) {
    const dbname = `${prefix}_${name}_${scope}`;
    await conn.query(`CREATE DATABASE ${dbname}`);
    const url = new URL(baseUrl);
    url.pathname = `/${dbname}`;
    env[`MIGRATE_${scope.toUpperCase()}_DATABASE_URL`] = url.toString();
    const db = await pgClient(url.toString());
    clients[scope] = db;
    if (scope === "hotel") {
      // The source starts with an empty database and runs the real hotel.
      // The target must stay offline and have no runtime defaults or IDs.
      if (empty) {
        const options = join(work, "prepare.json");
        save(options, { schema: "public" });
        run("prepare", env, "NOT_QUARANTINE", options);
        save(options, { schema });
        const template = run("prepare", env, "", options);
        assert.equal(template.empty, true);
        assert.equal(template.schema, schema);
        assert(template.tables > 100);
        assert.equal(template.version, softwareVersion);
        run("prepare", env, "TARGET_DATABASE_NOT_EMPTY", options);
        await db.query(`SET search_path=${schema}`);
      }
      continue;
    }
    if (empty) await db.query(`CREATE SCHEMA ${schema}; SET search_path=${schema}`);
    if (services) {
      await tables(db, scope, empty);
    } else {
      await db.query(
        "CREATE TABLE people(id serial PRIMARY KEY, username text NOT NULL);CREATE TABLE sessions(id text PRIMARY KEY)",
      );
      if (!empty)
        await db.query(
          "INSERT INTO people(username) VALUES('isolated');INSERT INTO sessions VALUES ('temporary-session-007')",
        );
    }
  }
  return { ...clients, env };
};
function fixtures() {
  softwareVersion = readFileSync(new URL("../Cargo.toml", import.meta.url), "utf8").match(
    /^version\s*=\s*"([^"]+)"/m,
  )?.[1];
  assert(softwareVersion);
  const revision = process.env.HOTEL_REVISION ?? "local";
  const channel = process.env.HOTEL_CHANNEL ?? "local";
  for (const k of ["runtime", "legal", "templates", "keys"])
    mkdirSync(join(assets, k), { recursive: true });
  for (const app of ["hotel", "admin", "studio", "traveler", "identity", "hotel-transfer"])
    save(join(application, app), `synthetic test fixture ${app}`);
  save(
    join(application, "BUILD"),
    `commit=${revision}\nversion=${softwareVersion}\nchannel=${channel}\n`,
  );
  save(join(assets, "legal/versions.json"), { terms: softwareVersion });
  save(join(assets, "templates/deployment.json"), { channel });
  save(join(assets, "keys/rauthy.key"), randomBytes(32));
  save(join(assets, "keys/studio.key"), studioKey);
  if (services) assetsForProfiles(work, assets, save);
  const builder = generateKeyPairSync("ed25519").privateKey;
  save(
    join(assets, "keys/builder.seed"),
    builder.export({ type: "pkcs8", format: "der" }).subarray(-32),
  );
  return builder;
}
const enrolled = uuid();
const departed = uuid();
const revokedAfterBackup = uuid();
const group = uuid();
const delivery = uuid();
const envelope = randomBytes(64);
let roomReceipt;
const outstandingJob = uuid();
const completedJob = uuid();
async function addIdentity(db, id) {
  await db.query(
    "INSERT INTO device_identity(id,traveler_id,signing,exchange,state) VALUES($1,$2,$3,$4,'trusted')",
    [id, actor, randomBytes(32), randomBytes(32)],
  );
}
async function trustedDevices(db) {
  const { rows } = await db.query(
    "SELECT id FROM device_identity WHERE traveler_id=$1 AND state='trusted' ORDER BY id",
    [actor],
  );
  return rows.map((row) => row.id);
}
// Model a settled request and one whose outcome is unknown when the snapshot
// begins. Only reservation digests survive. There is no live provider key here.
async function seedBilling(db, sum) {
  await db.query(
    "INSERT INTO connector_key(id,dream,scope,payer,account,issued_by,budget,held,spent) VALUES($1,$2,'fixture','traveler',$3,$3,50,7,4)",
    [funding, dream, actor],
  );
  for (const [i, request] of charges.entries()) {
    await db.query(
      `INSERT INTO connector_charge(id,actor,dream,package,request,scope,operation,fingerprint,binding,
        dispatch,key_id,ceiling,state,cost,result,settled)
       VALUES(gen_random_uuid(),$1,$2,$3,$4,'fixture','send',$5,$6,$7,$8,7,$9,$10,$11,
         CASE WHEN $9='charged' THEN now() END)`,
      [
        actor,
        dream,
        sum,
        request,
        hash(request),
        hash(uuid()),
        hash(uuid()),
        funding,
        i ? "pending" : "charged",
        i ? null : 4,
        { request, accepted: true },
      ],
    );
  }
  await db.query(
    "INSERT INTO connector_consent VALUES($1,$2,$3,$4,$5,now()+interval '90 seconds',$6,$7,$8)",
    [actor, dream, sum, uuid(), hash(uuid()), hash(uuid()), hash(uuid()), uuid()],
  );
  await db.query("INSERT INTO function_award VALUES($1,$2,$3,'reward',CURRENT_DATE,10,$4)", [
    instance,
    dream,
    actor,
    awardRequest,
  ]);
  await db.query(
    "INSERT INTO function_receipt(actor,dream,request,fingerprint,result) VALUES($1,$2,$3,$4,$5)",
    [actor, dream, awardRequest, hash(awardRequest), { amount: 10 }],
  );
}

async function verifyBilling(db) {
  const rows = (
    await db.query(
      `SELECT c.request,c.state,c.cost::int,k.held::int,k.spent::int,c.result
       FROM connector_charge c JOIN connector_key k ON k.id=c.key_id
      WHERE c.dream=$1 AND c.actor=$2 ORDER BY c.state`,
      [dream, actor],
    )
  ).rows;
  assert.deepEqual(
    rows,
    charges.map((request, i) => ({
      request,
      state: i ? "pending" : "charged",
      cost: i ? null : 4,
      held: 7,
      spent: 4,
      result: { request, accepted: true },
    })),
  );
  assert.equal((await db.query("SELECT 1 FROM connector_consent")).rowCount, 0);
  assert.deepEqual(
    (
      await db.query(
        `SELECT a.request,a.amount::int,r.result FROM function_award a
       JOIN function_receipt r USING(actor,dream,request) WHERE a.actor=$1 AND a.dream=$2`,
        [actor, dream],
      )
    ).rows,
    [{ request: awardRequest, amount: 10, result: { amount: 10 } }],
  );
  console.log("S3.3 settled receipt, unresolved hold and single award intact, no live consent");
}

async function seed(db, store, builder, rpc, registry) {
  await db.query(
    "INSERT INTO traveler(id,subject,name,operator,creator) VALUES($1,'subject','Test',true,true)",
    [actor],
  );
  await readyAccounts(db, false);
  await addIdentity(db, enrolled);
  assert.deepEqual(await trustedDevices(db), [enrolled]);
  const source = fixtureSource(db, "notes");
  dream = (
    await rpc(
      "create",
      {
        slug: "notes",
        title: "旅行手记",
        summary: "同版接管",
        category: "工具",
        source,
      },
      "studio",
    )
  ).id;
  const pkg = recoveryProgram({ title: "旅行手记" });
  const revision = randomBytes(20).toString("hex");
  // Retain the signed input through the shared test fixture. Remove its
  // helper objects before any inventory or archive operation.
  await registry.setup();
  try {
    release = await stageProgram(
      { rpc, db, builder: { privateKey: builder }, instance },
      { dream, source, revision, pkg },
    );
  } finally {
    await db.query("DROP TRIGGER test_on_sign ON build_job; DROP FUNCTION test_signed_input()");
  }
  const sum = release.digest;
  await prepareEditionTerms(db);
  await rpc("publish", { dream, digest: sum, policy: "compatible" }, "studio");
  // A live visit and per-run choices are transient. A saved object choice
  // may travel in the backup but must never apply in a new epoch.
  const operation = hash(uuid());
  const run = uuid();
  const objectId = uuid();
  await db.query("INSERT INTO app_member(dream,account,member) VALUES($1,$2,$3)", [
    dream,
    actor,
    memberAlias,
  ]);
  await seedBilling(db, sum);
  // A durable refusal must survive even if a stale worker and a review
  // were present on the source machine. Neither can run on the standby.
  await db.query(
    "INSERT INTO background_choice(actor,dream,blocked,revision,pending_until) VALUES($1,$2,true,$3,now()+interval '90 seconds')",
    [actor, dream, reviewRevision],
  );
  await db.query(
    "INSERT INTO background_execution(actor,dream,login,epoch,scope,mode,module,action,expires) VALUES($1,$2,$3,1,$4,'long','notebook','notes.list',now()+interval '60 seconds')",
    [actor, dream, uuid(), hash(uuid())],
  );
  await db.query(
    "INSERT INTO member_card(dream,account,member,joined,edition,avatar) VALUES($1,$2,$3,true,$4,'moon')",
    [dream, actor, memberAlias, sum],
  );
  await db.query(
    "INSERT INTO member_invite(dream,account,hash,expires,epoch,edition) VALUES($1,$2,$3,now()+interval '10 minutes',1,$4)",
    [dream, actor, hash(uuid()), sum],
  );
  await db.query(
    "INSERT INTO cloud_login(operation,actor,bound,expires) VALUES($1,$2,$3,now()+interval '1 hour')",
    [operation, actor, hash(uuid())],
  );
  await db.query(
    "INSERT INTO cloud_run(id,actor,dream,package,source,operation,epoch,expires,issuer) VALUES($1,$2,$3,$4,'main',$5,1,now()+interval '1 hour','bridge')",
    [run, actor, dream, sum, operation],
  );
  await db.query(
    "INSERT INTO cloud_object(dream,resource,kind,object_id,declaration,revision,encrypted) VALUES($1,'privateDiary','database',$2,$3,1,false)",
    [dream, objectId, { purpose: "旅行回顾", contents: ["日记正文"], revision: 1 }],
  );
  // Control records only. No production device material is needed for migration.
  await db.query(
    "INSERT INTO device_identity(id,traveler_id,signing,exchange,state) VALUES($1,$2,$3,$4,'revoked')",
    [departed, actor, randomBytes(32), randomBytes(32)],
  );
  await db.query(
    "INSERT INTO mls_group(id,dream_id,owner_id,epoch,tree_hash) VALUES($1,$2,$3,2,$4)",
    [group, dream, actor, hash(group)],
  );
  await db.query(
    "INSERT INTO mls_group_member(group_id,traveler_id,device_id,joined_epoch,removed_epoch) VALUES($1,$2,$3,0,NULL),($1,$2,$4,0,2)",
    [group, actor, enrolled, departed],
  );
  await db.query(
    "INSERT INTO mls_delivery(id,group_id,route,sender_id,sender_device,epoch,transport_group,ciphertext) VALUES($1,$2,'note.update',$3,$4,2,$2,$5)",
    [delivery, group, actor, enrolled, envelope],
  );
  await db.query(
    "INSERT INTO mls_key_package(instance_id,traveler_id,device_id,dream_id,ciphersuite,package_bytes,digest) VALUES($1,$2,$3,$4,1,$5,$6)",
    [instance, actor, enrolled, dream, randomBytes(64), hash(uuid())],
  );
  await db.query(
    "INSERT INTO sync_object_key(actor,object_id,key_version,nonce_b64,wrapped_b64) VALUES($1,$2,2,$3,$4)",
    [actor, objectId, randomBytes(12).toString("base64"), randomBytes(48).toString("base64")],
  );
  await db.query(
    "INSERT INTO managed_subscription(actor,dream,scope,generation,known,private_run,private_object,binding) VALUES($1,$2,$3,1,'{}',$4,$5,'transfer-test-binding')",
    [actor, dream, hash(uuid()), run, objectId],
  );
  await db.query(
    "INSERT INTO upload_consent(traveler_id,dream_id,request_id,login_session,metadata,epoch) VALUES($1,$2,$3,$4,$5,1)",
    [actor, dream, uuid(), uuid(), "1".repeat(64)],
  );
  await db.query("INSERT INTO cloud_run_preference(run,object_id,revision) VALUES($1,$2,1)", [
    run,
    objectId,
  ]);
  await db.query(
    "INSERT INTO cloud_preference(actor,object_id,revision,trust,epoch,package,local_digest) VALUES($1,$2,1,$3,1,$4,$5)",
    [actor, objectId, hash(uuid()), sum, pkg.layers.bridge.sha256],
  );
  await db.query(
    "INSERT INTO cloud_prompt(run,request,object_id,fingerprint,mode,transport,display,revision,login_revision) VALUES($1,$2,$3,$4,'external','direct','{}',1,1)",
    [run, uuid(), objectId, hash(uuid())],
  );
  await db.query(
    "INSERT INTO device_challenge(traveler_id,nonce,body,revision,expires,operation) VALUES ($1,$2,'{}',1,now()+interval '120 seconds',$3)",
    [actor, uuid(), operation],
  );
  await db.query("INSERT INTO restore_review VALUES ($1,'preflight','obsolete',now())", [actor]);
  const ctx = await openProgram(rpc);
  roomReceipt = await seedManagedRoom(db, dream, actor, enrolled);
  const login = uuid();
  const cloud = folderSession(rpc, ctx, login);
  const pixels = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
    "base64",
  );
  const upload = {
    request: uuid(),
    bytes: pixels.length,
    checksum: hash(hash(pixels)),
    name: "preview.png",
    kind: "image/png",
  };
  await rpc(
    "consentUpload",
    { dream, folder: "archive", ...upload },
    "traveler",
    200,
    "subject",
    now(),
    login,
  );
  fileId = (await cloud("fileBegin", upload, 200, "subject")).id;
  const common = { id: fileId, request: upload.request };
  await cloud(
    "filePart",
    {
      ...common,
      part: 0,
      data: pixels.toString("base64"),
      sha256: hash(pixels),
    },
    200,
    "subject",
  );
  await cloud("fileCommit", common, 200, "subject");
  const parts = (
    await db.query(
      "SELECT part,hash,object_key AS key,bytes FROM attachment_chunk WHERE file_id=$1 ORDER BY part DESC",
      [fileId],
    )
  ).rows;
  assert.deepEqual(
    parts.map((part) => part.part),
    [0, -1],
  );
  for (const part of parts) {
    part.path = join(store, part.key.slice(0, 2), part.key);
    assert.equal(hash(readFileSync(part.path)), part.hash);
  }
  assert.equal(parts[0].hash, hash(pixels));
  await writeExample(rpc, ctx, "stored", "same release");
  const checkpoint = async () => (await rpc("checkpoint", {}, "admin")).point;
  const hour = Math.floor(now() / 3600);
  const ids = [];
  for (const age of [10, 48, 18 * 24, 92 * 24, 540 * 24]) {
    ids.push(await retimePoint(db, await checkpoint(), hour - age));
  }
  const manual = await checkpoint();
  const listed = await rpc("points", {}, "admin");
  assert.deepEqual(
    ids.map((id) => listed.find((p) => p.id === id).tier),
    [0, 1, 2, 3, 4],
  );
  assert(listed.some((p) => p.id === manual && p.locked && !p.automatic));
  for (const id of [...ids, manual]) {
    const result = await verifyHealthyPoint(
      (cmd, data, signal) => rpc(cmd, data, "admin", 200, "subject", now(), undefined, signal),
      id,
    );
    assert.equal(result.repairs, 0);
  }
  return { parts, ids, manual };
}

async function openProgram(rpc) {
  await rpc("allowProgram", {
    dream,
    digest: release.digest,
    allow: ["localCompute", "read", "write"],
  });
  const { epoch } = await rpc("open", release);
  assert(Number.isSafeInteger(epoch));
  return { ...release, epoch };
}

function writeExample(rpc, ctx, key, value) {
  return rpc("records", {
    ...ctx,
    resource: "notebook",
    operation: { kind: "commit", request: uuid(), actions: [{ kind: "kvSet", key, value }] },
  });
}

async function finishSource(db) {
  // The source is now stopped. Age a possible startup tick so the standby
  // can exercise its own hourly capture even when the test spans an hour.
  const hour = Math.floor(now() / 3600);
  const tick = (await db.query("SELECT id FROM checkpoint WHERE slot=$1", [hour])).rows[0];
  if (tick) await retimePoint(db, tick.id, hour - 11);
  inventory = (
    await db.query(
      "SELECT c.id, c.slot, c.locked, s.document, s.checksum FROM checkpoint c " +
        "JOIN checkpoint_seal s ON s.point=c.id JOIN checkpoint_mirror m ON m.point=c.id " +
        "WHERE m.document=s.document AND m.checksum=s.checksum ORDER BY c.id",
    )
  ).rows;
  assert(inventory.length >= 6);
  assert.equal(inventory.length, (await db.query("SELECT id FROM checkpoint")).rowCount);
  await db.query(
    "INSERT INTO verify_job(id,point,status) VALUES($1,gen_random_uuid(),'running'),($2,gen_random_uuid(),'completed')",
    [outstandingJob, completedJob],
  );
}

// Capture the original trust roster before exercising the ordinary device
// state transition. Only device_identity is changed in the guarded input.
async function backupBeforeRevocation(src, backup) {
  await addIdentity(src.hotel, revokedAfterBackup);
  assert.deepEqual(await trustedDevices(src.hotel), [enrolled, revokedAfterBackup].sort());
  const path = join(work, "before-revocation");
  approve("backup");
  save(config, { ...backup, package: path });
  const saved = run("backup", src.env);
  const changed = await src.hotel.query(
    "UPDATE device_identity SET state='revoked',changed=now() WHERE traveler_id=$1 AND id=$2 AND state='trusted'",
    [actor, revokedAfterBackup],
  );
  assert.equal(changed.rowCount, 1);
  assert.deepEqual(await trustedDevices(src.hotel), [enrolled]);
  return { path, id: saved.package };
}

function checkRestoreReceipt(generation, summary, error = null) {
  const receipt = read(join(work, `${generation}.receipt`));
  assert.equal(receipt.generation, generation);
  assert.equal(receipt.operator, actor);
  assert.equal(receipt.scope, "restore");
  assert.equal(receipt.success, error === null);
  assert.equal(receipt.error, error);
  assert.deepEqual(receipt.summary, summary);
}

// Hash the small synthetic fixture once all standby writers have stopped.
// Compare row contents as well as counts without printing application data.
async function targetDigests(dest, marker, objects) {
  const result = {};
  for (const table of [
    "hotel_instance",
    "traveler",
    "device_identity",
    "mls_group",
    "mls_group_member",
    "mls_delivery",
    "secure_room",
    "secure_room_device",
    "secure_message",
    "secure_member",
    "sync_object_key",
    "checkpoint",
    "checkpoint_mirror",
    "verify_job",
    "journal",
    "attachment",
    "event_log",
    "connector_charge",
    "function_receipt",
  ]) {
    const { rows } = await dest.hotel.query(
      `SELECT row_to_json(t)::text AS item FROM ${table} t ORDER BY 1`,
    );
    result[table] = hash(JSON.stringify(rows));
  }
  const identity = services ? "users" : "people";
  const { rows } = await dest.rauthy.query(
    `SELECT row_to_json(t)::text AS item FROM ${identity} t ORDER BY 1`,
  );
  result.identity = hash(JSON.stringify(rows));
  result.marker = hash(readFileSync(marker));
  result.objects = objects.map((o) =>
    hash(readFileSync(join(dest.env.FILE_ROOT, o.key.slice(0, 2), o.key))),
  );
  return result;
}

async function pressure(src, backup, blob) {
  async function denied(label, code) {
    const badPath = join(work, label);
    save(config, { ...backup, package: badPath });
    const { generation } = approve("backup");
    run("backup", src.env, code);
    assert(!existsSync(join(badPath, "index.json")));
    assert.equal(read(join(work, `${generation}.receipt`)).success, false);
  }
  await src.hotel.query("SELECT pg_advisory_lock(208040)");
  try {
    await denied("busy", "RECLAMATION_IN_PROGRESS");
  } finally {
    await src.hotel.query("SELECT pg_advisory_unlock(208040)");
  }
  await src.hotel.query("BEGIN; LOCK TABLE checkpoint IN ROW EXCLUSIVE MODE");
  try {
    const started = Date.now();
    await denied("blocked", "DATABASE_ERROR");
    assert(Date.now() - started < 30000);
  } finally {
    await src.hotel.query("ROLLBACK");
  }
  await src.hotel.query("BEGIN; LOCK TABLE attachment IN ROW EXCLUSIVE MODE NOWAIT; ROLLBACK");
  if (services) {
    await src.rauthy.query("ALTER TABLE users ADD COLUMN unclassified text");
    await denied("column-drift", "SERVICE_SCHEMA_CHANGED");
    await src.rauthy.query("ALTER TABLE users DROP COLUMN unclassified");
  }
  const signing = join(assets, "keys/builder.seed");
  renameSync(signing, `${signing}.off`);
  try {
    await denied("missing-key", "FILESYSTEM_ERROR");
  } finally {
    renameSync(`${signing}.off`, signing);
  }
  const staging = join(assets, "keys/studio.key");
  save(staging, randomBytes(32));
  try {
    await denied("studio-key", "STUDIO_KEY_MISMATCH");
  } finally {
    save(staging, studioKey);
  }
  const payload = readFileSync(blob.path);
  const changed = Buffer.from(payload);
  changed[0] ^= 1;
  save(blob.path, changed);
  try {
    await denied("bad-blob", "OBJECT_MISSING_OR_CORRUPT");
  } finally {
    save(blob.path, payload);
  }
  console.log("GC exclusion, writer timeout, release on error, missing key and corrupted blob OK");
  save(config, backup);
  approve("backup");
  const job = spawn(root, ["backup", config], {
    cwd: work,
    env: src.env,
    windowsHide: true,
    stdio: ["ignore", "pipe", "pipe"],
  });
  let finished = false;
  let output = "";
  let problem = "";
  job.stdout.on("data", (part) => {
    output += part.toString();
  });
  job.stderr.on("data", (part) => {
    problem += part.toString();
  });
  const code = new Promise((done) =>
    job.once("close", (v) => {
      finished = true;
      done(v);
    }),
  );
  let writes = 0;
  while (!finished) {
    await src.hotel.query(
      "BEGIN; UPDATE traveler SET revision=revision+1; UPDATE checkpoint SET locked=locked; COMMIT",
    );
    writes++;
    await pause(10);
  }
  assert.equal(await code, 0, problem);
  assert(writes > 0);
  console.log("Concurrent transactions", writes);
  return JSON.parse(output);
}
async function gateway(env, id, disable = false, operation = null) {
  const ticket = randomBytes(32).toString("base64url");
  const ticketHash = hash(ticket);
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const device = publicKey.export({ type: "spki", format: "der" }).subarray(-32);
  const deviceKey = join(work, "device.pub");
  save(deviceKey, device);
  const action = operation?.target ? "restore" : operation ? "backup" : "serve";
  const transport = operation ? join(work, "service.json") : null;
  const { generation } = approve(action, {
    package: id,
    ticketHash,
    deviceHash: hash(device),
    ...(operation?.target ? { target, restrictionsHash: hash(readFileSync(witness)) } : {}),
  });
  if (operation) save(transport, operation);
  const port = await testPort();
  save(config, {
    permit,
    instance,
    package: operation?.package ?? archive,
    ...(operation ? { action, operation: transport } : {}),
    authority: common.authority,
    deviceKey,
    ticketHash,
    port,
    hotelSchema: operation?.databases.hotel.schema ?? "public",
  });
  const centralPolicy = join(work, "master-transfer-policy.json");
  save(centralPolicy, policy);
  const proc = spawn(root, ["serve", config], {
    cwd: work,
    env: { ...env, TRANSFER_POLICY_PATH: centralPolicy },
    windowsHide: true,
    stdio: ["ignore", "ignore", "pipe"],
  });
  let failure = "";
  proc.stderr.on("data", (msg) => {
    failure += msg.toString();
  });
  try {
    const url = `http://127.0.0.1:${port}`;
    const index = "/v1/index";
    let ready = false;
    for (let i = 0; i < 120; i++) {
      try {
        const r = await fetch(url + index);
        assert.equal(r.status, 403);
        ready = true;
        break;
      } catch {
        await pause(50);
      }
    }
    assert(ready, `gateway startup ${failure}`);
    function request(path, method = "GET", nonce = uuid(), body = undefined) {
      const ts = now();
      const payload = [
        "daydream/transfer/request/1",
        generation,
        id,
        method,
        path,
        nonce,
        ts,
        ticketHash,
      ].join("\n");
      const signature = sign(null, Buffer.from(payload), privateKey).toString("base64url");
      return fetch(url + path, {
        method,
        body,
        headers: {
          Authorization: `Bearer ${ticket}`,
          "X-Transfer-Nonce": nonce,
          "X-Transfer-Time": String(ts),
          "X-Transfer-Signature": signature,
        },
      });
    }
    if (operation && process.env.TRANSFER_WINDOWS_TEST) {
      assert.equal(process.platform, "win32");
      save(join(work, "device-test.pk8"), privateKey.export({ type: "pkcs8", format: "der" }));
      save(join(work, "device-test.json"), {
        action,
        instance,
        actor,
        package: id,
        generation,
        gateway: port,
        ticket,
        device: device.toString("base64url"),
        target: operation.target,
        authority: readFileSync(common.authority).toString("base64url"),
        expiresAt: read(permit).expiresAt,
      });
      const result = spawnSync(
        "python",
        ["-I", fileURLToPath(new URL("./ssh-fixture.py", import.meta.url)), work],
        {
          windowsHide: true,
          encoding: "utf8",
          timeout: 170000,
          env: { ...process.env, DDH_SSH_EXPECTED_POINTS: String(inventory.length) },
        },
      );
      assert.equal(result.status, 0, result.stdout + result.stderr);
      assert.match(result.stdout, /1 passed/);
      for (let i = 0; i < 80 && proc.exitCode === null; i++) await pause(50);
      assert.equal(proc.exitCode, 0, failure);
      const receipt = read(join(work, `${generation}.receipt`));
      assert.equal(receipt.success, true);
      console.log("Windows OpenSSH tunnel, wrong key denied, reconnect, receipt OK", action);
      return receipt.summary;
    }
    const parseJsonSafe = async (res) => {
      const text = await res.text();
      if (!text.trim()) {
        return {
          error: res.status === 408 ? "REQUEST_TIMEOUT" : "UPSTREAM_UNAVAILABLE",
          status: res.status,
        };
      }
      try {
        return JSON.parse(text);
      } catch {
        return {
          error: res.status === 408 ? "REQUEST_TIMEOUT" : "UPSTREAM_UNAVAILABLE",
          status: res.status,
        };
      }
    };
    if (operation) {
      const query = async () => {
        const response = await request("/v1/status");
        assert.equal(response.status, 200);
        return parseJsonSafe(response);
      };
      const before = await query();
      assert.equal(before.phase, "waiting");
      assert.equal(before.actor, actor);
      assert.equal(before.action, action);
      assert.equal(before.package, id);
      assert.equal((await request(index)).status, 403);
      if (action === "restore") {
        const raw = readFileSync(join(archive, "index.json"));
        const send = () => request(index, "PUT", uuid(), raw);
        const incoming = (await parseJsonSafe(await send())).received;
        assert.equal(incoming.length, 0);
        assert.equal((await request("/v1/start", "POST")).status, 422);
        const ids = Object.keys(JSON.parse(raw).index.blocks);
        const replayed = ids[0];
        const put = (key, body) => request(`/v1/blocks/${key}`, "PUT", uuid(), body);
        assert.equal((await put(replayed, Buffer.alloc(1))).status, 422);
        // Duplicate uploads must see a complete persisted block, never a
        // partial write. Independent requests may finish out of order.
        const submit = async (block) => {
          const body = readFileSync(join(archive, "blocks", block));
          const r = await put(block, body);
          assert.equal(r.status, 200);
          assert.deepEqual(await r.json(), { received: true });
        };
        await Promise.all(Array.from({ length: 8 }, () => submit(replayed)));
        assert.deepEqual((await (await send()).json()).received, [replayed]);
        for (let n = 1; n < ids.length; n += 8) await Promise.all(ids.slice(n, n + 8).map(submit));
        console.log("Concurrent block sync and repeated writes OK");
        assert.equal((await (await send()).json()).received.length, ids.length);
      }
      assert.equal((await request("/v1/start", "POST")).status, 200);
      let state;
      for (let i = 0; i < 900; i++) {
        state = await query();
        if (state.phase !== "working") break;
        await pause(100);
      }
      assert.equal(state.phase, "complete", state.error ?? failure);
      assert.equal(state.result.package, id);
      assert.equal(state.result.checkpoints, inventory.length);
      assert.equal((await request("/v1/start", "POST")).status, 200);
      if (action === "backup") {
        const output = await request(index);
        assert.equal(output.status, 200);
        const raw = await output.json();
        for (const block of Object.keys(raw.index.blocks)) {
          const r = await request(`/v1/blocks/${block}`);
          assert.equal(hash(Buffer.from(await r.arrayBuffer())), block);
        }
      }
      assert.equal((await request("/v1/finish", "POST")).status, 204);
      for (let i = 0; i < 80 && proc.exitCode === null; i++) await pause(50);
      assert.equal(proc.exitCode, 0, failure);
      console.log("Approved remote", action, "verified plus idempotent restart, complete receipt");
      return state.result;
    }
    const nonce = uuid();
    const res = await request(index, "GET", nonce);
    assert.equal(res.status, 200);
    const json = await parseJsonSafe(res);
    assert.equal((await request(index, "GET", nonce)).status, 403);
    for (const id of Object.keys(json.index.blocks)) {
      const b = await request(`/v1/blocks/${id}`);
      assert.equal(hash(Buffer.from(await b.arrayBuffer())), id);
    }
    if (disable) {
      save(centralPolicy, { ...policy, enabled: false });
      assert.equal(read(policyFile).enabled, true);
    } else {
      assert.equal((await request("/v1/cancel", "POST")).status, 204);
    }
    const denied = await request(index)
      .then((r) => r.status)
      .catch(() => 403);
    assert.equal(denied, 403);
    if (disable) {
      policy.epoch = uuid();
      save(policyFile, policy);
      save(centralPolicy, policy);
      run("serve", { ...env, TRANSFER_POLICY_PATH: centralPolicy }, "TRANSFER_DISABLED");
      console.log("Disable rejects in-flight ticket and old epoch after re-enable");
    } else console.log("Gateway ticket, device, replay, block digests and cancellation OK");
  } finally {
    if (proc.exitCode === null) proc.kill();
  }
}
const backends = [];
// Neither disposable hotel inherits service credentials or shares an HTTP
// port. The anonymous source fixture is stopped before the archive is taken.
async function withHotel(dest, builder, schema, workWith, origin) {
  const url = new URL(dest.env.MIGRATE_HOTEL_DATABASE_URL);
  url.searchParams.set("options", `-csearch_path=${schema}`);
  const bind = `127.0.0.1:${await testPort()}`;
  const keys = Object.fromEntries(
    ["admin", "traveler", "studio"].map((product) => [product, randomBytes(32).toString("hex")]),
  );
  const env = Object.fromEntries(
    Object.entries(dest.env).filter(
      ([k]) => k.startsWith("FILE_") || ["SystemRoot", "PATH", "TEMP", "TMP"].includes(k),
    ),
  );
  const hotel = spawn(executable, [], {
    windowsHide: true,
    cwd: work,
    stdio: "inherit",
    env: {
      ...env,
      HOTEL_ID: instance,
      HOTEL_BIND: bind,
      KEY_ADMIN: keys.admin,
      KEY_TRAVELER: keys.traveler,
      KEY_STUDIO: keys.studio,
      ...(origin ? { PUBLIC_GIT_ORIGIN: origin } : {}),
      HOTEL_DATA_KEY: studioKey.toString("base64url"),
      DATABASE_URL: url.href,
      HOTEL_VISIT_KEY: randomBytes(32).toString("base64url"),
      BUILDER_PUBLIC_KEY: builder.export({ format: "jwk" }).x,
    },
  });
  const rpc = async (
    command,
    data = {},
    product = "traveler",
    status = 200,
    subject = "subject",
    authenticated = now(),
    pushSession = undefined,
    signal = undefined,
    extra = {},
  ) => {
    const legalSequence = pushSession
      ? Number(
          (
            await dest.hotel.query(
              "SELECT e.sequence FROM legal_event e JOIN traveler a ON e.account=a.id " +
                "WHERE a.subject=$1 AND e.issue=(SELECT digest FROM legal_issue WHERE scope='hotel' ORDER BY revision DESC LIMIT 1) " +
                "AND e.action='accepted' AND e.purpose='' ORDER BY e.sequence DESC LIMIT 1",
              [subject],
            )
          ).rows[0].sequence,
        )
      : undefined;
    const r = await fetch(`http://${bind}/v2`, {
      signal,
      method: "POST",
      headers: { "content-type": "application/json", "x-hotel-key": keys[product] },
      body: JSON.stringify({
        ...extra,
        instance,
        product,
        subject,
        command,
        authenticated,
        data,
        pushSession,
        legalSequence,
      }),
    });
    const text = await r.text();
    let v;
    try {
      v = text.trim()
        ? JSON.parse(text)
        : { error: r.status === 408 ? "REQUEST_TIMEOUT" : "UPSTREAM_UNAVAILABLE" };
    } catch {
      v = { error: r.status === 408 ? "REQUEST_TIMEOUT" : "UPSTREAM_UNAVAILABLE" };
    }
    assert.equal(r.status, status, `${command} ${String(v.error)}`);
    return v;
  };
  try {
    for (let i = 0; i < 160; i++) {
      assert.equal(hotel.exitCode, null);
      if ((await fetch(`http://${bind}/ready`).catch(() => null))?.ok) {
        const statusUrl = new URL("/health", `http://${bind}`);
        const health = await (await fetch(statusUrl)).json();
        assert.equal(health.version, softwareVersion);
        assert.equal(health.build, process.env.HOTEL_REVISION ?? "local");
        assert.equal(health.channel, process.env.HOTEL_CHANNEL ?? "local");
        return await workWith(rpc);
      }
      await pause(100);
    }
    throw Error("Hotel readiness timeout");
  } finally {
    if (hotel.exitCode === null) {
      const done = new Promise((ok) => hotel.once("exit", ok));
      hotel.kill();
      await done;
    }
  }
}

// Run the actual published package only on the isolated standby after
// fencing the source. The restored edition must work with no source server.
async function takeover(dest, builder, { parts, ids, manual }) {
  const oldPoints = inventory.map((p) => p.id);
  await withHotel(dest, builder, schema, async (rpc) => {
    const call = (cmd, data, signal) =>
      rpc(cmd, data, "admin", 200, "subject", now(), undefined, signal);
    const restoredActor = await call("me");
    assert.equal(restoredActor.id, actor);
    assert.deepEqual(restoredActor.loginChoices, {
      preset: "personal",
      cloudAllowed: [],
      cloudPrivacy: false,
      localPrivacy: false,
      device: false,
    });
    const listed = await call("points");
    assert.deepEqual(
      ids.map((id) => listed.find((p) => p.id === id).tier),
      [0, 1, 2, 3, 4],
    );
    assert(listed.some((p) => p.id === manual && p.locked && !p.automatic));
    const ctx = await openProgram(rpc);
    assert.equal(ctx.epoch, 2);
    const get = (key) =>
      rpc("records", {
        ...ctx,
        resource: "notebook",
        operation: { kind: "kvGet", key },
      });
    assert.equal((await get("stored")).value, "same release");
    const cloud = folderSession(rpc, ctx);
    for (const part of parts) {
      const select = part.part === -1 ? { variant: "thumbnail" } : { part: part.part };
      const result = await cloud("fileRead", { id: fileId, ...select }, 200, "subject");
      assert.equal(hash(Buffer.from(result.data, "base64")), part.hash);
    }
    for (const point of oldPoints) {
      const result = await verifyHealthyPoint(call, point);
      assert.equal(result.valid, true);
      assert.equal(result.repairs, 0);
    }
    const fresh = (await call("checkpoint")).point;
    await dest.hotel.query("UPDATE traveler SET favorites=ARRAY[$1::uuid] WHERE id=$2", [
      dream,
      actor,
    ]);
    for (const [scope, point, target] of [
      ["traveler", fresh, { traveler: actor }],
      ["dream", ids[0], { dream }],
      ["hotel", ids[1], {}],
    ]) {
      const proof = `proof-${scope}`;
      if (scope !== "traveler") {
        await writeExample(rpc, ctx, proof, scope);
        assert.equal((await get(proof)).value, scope);
      }
      const request = { scope, point, ...target };
      const before = await call("inspect", request);
      assert.equal(before.changes, 1);
      const restored = await call("restore", {
        ...request,
        confirmScope: scope,
        confirm: before.plan,
      });
      assert.equal(restored.count, 1);
      ctx.epoch = (await rpc("open", release)).epoch;
      assert.equal((await get("stored")).value, "same release");
      if (scope !== "traveler") assert.equal((await get(proof)).value, null);
      assert.equal((await verifyHealthyPoint(call, restored.guard)).valid, true);
      assert.equal((await call("inspect", request)).changes, 0);
    }
    await verifyBilling(dest.hotel);
    // Automatic capture starts after the login grace period.
    let after = await call("points");
    for (let i = 0; i < 60; i++) {
      if (after.some((x) => x.automatic && !oldPoints.includes(x.id))) break;
      await pause(250);
      after = await call("points");
    }
    assert(after.some((x) => x.id === fresh));
    assert(after.some((x) => x.automatic && !oldPoints.includes(x.id)));
    console.log(
      "Isolated standby: all five tiers, locked manual point, real edition, files, thumbnail, new captures and scoped recovery verified",
    );
  });
}
async function storageSide(db, direction) {
  if (process.env.TRANSFER_STORAGE !== direction) return;
  const access = randomBytes(10).toString("hex");
  const child = fork(
    new URL("./object-fixture.mjs", import.meta.url),
    [db.env.FILE_ROOT, instance, access],
    { windowsHide: true, env: {}, stdio: ["ignore", "inherit", "inherit", "ipc"] },
  );
  backends.push(child);
  const port = await new Promise((ok, fail) => {
    child.once("message", ok);
    child.once("exit", () => fail(Error("object fixture exited")));
  });
  Object.assign(db.env, {
    FILE_BACKEND: "s3",
    FILE_S3_ACCESS_KEY: access,
    FILE_S3_SECRET_KEY: randomBytes(32).toString("hex"),
    FILE_S3_ENDPOINT: `http://127.0.0.1:${port}`,
    FILE_S3_PREFIX: "isolated",
    FILE_S3_BUCKET: "ddh-qa",
    FILE_S3_REGION: "us-east-1",
  });
}
try {
  const builder = fixtures();
  run("keygen", process.env);
  const src = await using(base, "source", false);
  const dest = await using(base, "target", true);
  const registry = await sourceFixture(src.hotel);
  let captured;
  try {
    captured = await withHotel(
      src,
      builder,
      "public",
      (rpc) => seed(src.hotel, src.env.FILE_ROOT, builder, rpc, registry),
      registry.origin,
    );
  } finally {
    registry.close();
  }
  await finishSource(src.hotel);
  const [original, thumb] = captured.parts;
  await storageSide(src, "source-s3");
  await storageSide(dest, "target-s3");
  console.log("Cross-backend", src.env.FILE_BACKEND, "to", dest.env.FILE_BACKEND);
  const backup = {
    ...common,
    databases: input,
    assets,
    forgeHook,
    signing: join(key, "source.pk8"),
  };
  save(config, backup);
  approve("backup");
  run("backup", src.env, "TRANSFER_DISABLED");
  save(policyFile, policy);
  approve("backup", { enabled: false });
  run("backup", src.env, "TRANSFER_DISABLED");
  approve("backup", { actor: uuid() });
  run("backup", src.env, "OPERATOR_REQUIRED");
  const older = await backupBeforeRevocation(src, backup);
  const exported = await pressure(src, backup, thumb);
  assert.notEqual(older.id, exported.package);
  assert.equal(exported.checkpoints, inventory.length);
  assert(exported.freezeMs < 30000);
  console.log(
    "Source inventory",
    exported.checkpoints,
    "checkpoints, short lock",
    exported.freezeMs,
    "ms",
  );
  const sshBlob = () =>
    Buffer.concat([
      Buffer.from("0000000b7373682d6564323535313900000020", "hex"),
      randomBytes(32),
    ]).toString("base64");
  const paired = join(work, "pairing");
  mkdirSync(paired);
  const approveJob = join(paired, "job.json");
  const destPermit = join(paired, "permit.json");
  const outputDir = join(paired, "unused");
  const devicePair = generateKeyPairSync("ed25519");
  const approvedDevice = devicePair.publicKey.export({ type: "spki", format: "der" }).subarray(-32);
  save(approveJob, { ...backup, permit: destPermit, package: outputDir });
  const approvalRequest = {
    action: "backup",
    instance,
    actor,
    epoch: policy.epoch,
    expiresAt: now() + 90,
    package: outputDir,
    authority: common.authority,
    operation: approveJob,
    hotelSchema: "public",
    host: "lab.example",
    port: 22,
    user: "backup",
    gateway: 9029,
    hostKey: sshBlob(),
    identity: sshBlob(),
    device: approvedDevice.toString("base64url"),
  };
  save(join(paired, "approval.json"), approvalRequest);
  run("issue", src.env, "TRANSFER_DISABLED", join(paired, "approval.json"));
  assert.equal(existsSync(destPermit), false);
  save(join(paired, "transfer-policy.json"), policy);
  save(join(paired, "approval.json"), { ...approvalRequest, actor: uuid() });
  run("issue", src.env, "OPERATOR_REQUIRED", join(paired, "approval.json"));
  save(join(paired, "approval.json"), approvalRequest);
  const issued = run("issue", src.env, "", join(paired, "approval.json"));
  const issuedPermit = read(destPermit);
  const windows = read(join(paired, "windows.json"));
  assert.equal(windows.generation, issued.generation);
  assert.equal(windows.package, issued.package);
  assert.equal(hash(windows.ticket), issuedPermit.ticketHash);
  assert.equal(hash(approvedDevice), issuedPermit.deviceHash);
  assert.equal(read(join(paired, "serve.json")).ticketHash, issuedPermit.ticketHash);
  run("issue", src.env, "FILESYSTEM_ERROR", join(paired, "approval.json"));
  console.log("Manual issuance denied by default, operator, device, no replacement OK");
  await gateway(src.env, exported.package);
  await gateway(src.env, exported.package, true);
  const incremental = await gateway(src.env, uuid(), false, {
    ...backup,
    package: secondary,
    previous: archive,
  });
  assert(incremental.reusedBytes > 0);
  console.log("Reused ciphertext bytes", incremental.reusedBytes);
  const index = read(join(archive, "index.json"));
  const block = join(archive, "blocks", Object.keys(index.index.blocks)[0]);
  const originalBlock = readFileSync(block);
  const corrupt = Buffer.from(originalBlock);
  corrupt[0] ^= 1;
  save(block, corrupt);
  approve("verify");
  save(config, common);
  run("verify", src.env, "INTEGRITY_FAILURE");
  save(block, originalBlock);
  const wrong = join(work, "decoy.key");
  save(wrong, randomBytes(32));
  approve("verify");
  save(config, { ...common, recovery: wrong });
  run("verify", src.env, "BLOCK_AUTH_FAILED");
  approve("verify");
  save(config, { ...common, authority: wrong });
  run("verify", src.env, "INVALID_SIGNATURE");
  approve("verify");
  save(config, common);
  run("verify", src.env);
  console.log("Tamper, wrong signing authority, wrong recovery key denied");
  approve("witness");
  save(config, {
    instance,
    permit,
    package: witness,
    forgeHook,
    signing: join(key, "restrictions.pk8"),
    databases: input,
  });
  const stale = join(work, "stale.json");
  await src.hotel.query("UPDATE traveler SET enabled=false WHERE NOT operator");
  await src.hotel.query("UPDATE traveler SET trust_revision=trust_revision+1");
  const staleApproval = run("witness", src.env);
  renameSync(witness, stale);
  await src.hotel.query("UPDATE traveler SET trust_revision=trust_revision-1");
  approve("witness");
  const restriction = run("witness", src.env);
  // Capture a newer membership witness after a normal departure. The earlier
  // archive must be rejected even when the traveler itself is still enabled.
  const membershipWitness = join(work, "membership-stale.json");
  await src.hotel.query("UPDATE mls_group_member SET removed_epoch=2 WHERE device_id=$1", [
    enrolled,
  ]);
  approve("witness");
  save(config, { ...read(config), package: membershipWitness });
  const membershipApproval = run("witness", src.env);
  // Restore the original isolated fixture for the remaining independent tests.
  await src.hotel.query("UPDATE mls_group_member SET removed_epoch=NULL WHERE device_id=$1", [
    enrolled,
  ]);
  // Loss of room admission must independently invalidate the archive, even
  // before an owner can publish the corresponding MLS membership commit.
  const roomWitness = join(work, "room-stale.json");
  await src.hotel.query("DELETE FROM secure_room_device WHERE room=$1 AND device=$2", [
    roomReceipt.room,
    enrolled,
  ]);
  approve("witness");
  save(config, { ...read(config), package: roomWitness });
  const roomApproval = run("witness", src.env);
  await src.hotel.query(
    "INSERT INTO secure_room_device(room,device,joined_epoch) VALUES ($1,$2,0)",
    [roomReceipt.room, enrolled],
  );
  const policyWitness = join(work, "policy-stale.json");
  await src.hotel.query("UPDATE function_policy SET revision=revision+1");
  approve("witness");
  save(config, { ...read(config), package: policyWitness });
  const policyApproval = run("witness", src.env);
  await src.hotel.query("UPDATE function_policy SET revision=revision-1");
  const taskWitness = join(work, "background-stale.json");
  await src.hotel.query("UPDATE background_choice SET blocked=false WHERE actor=$1", [actor]);
  approve("witness");
  save(config, { ...read(config), package: taskWitness });
  const taskApproval = run("witness", src.env);
  await src.hotel.query(
    "UPDATE background_choice SET blocked=true,revision=gen_random_uuid(),pending_until=NULL WHERE actor=$1",
    [actor],
  );
  const quarantine = join(work, "restore");
  const restore = {
    ...common,
    witness,
    witnessKey: join(key, "restrictions.pub"),
    databases: Object.fromEntries(
      Object.entries(input).map(([name, cfg]) => [name, { ...cfg, schema }]),
    ),
    target,
    assets: quarantine,
  };
  const approval = {
    package: exported.package,
    target,
    restrictionsHash: restriction.receiptSha256,
  };
  const rejected = approve("restore", { ...approval, package: older.id });
  save(config, { ...restore, package: older.path });
  run("restore", dest.env, "RESTRICTIONS_CHANGED");
  checkRestoreReceipt(rejected.generation, null, "RESTRICTIONS_CHANGED");
  assert.equal((await dest.hotel.query("SELECT 1 FROM device_identity")).rowCount, 0);
  assert.equal((await dest.hotel.query("SELECT 1 FROM hotel_instance")).rowCount, 0);
  assert(!existsSync(quarantine));
  console.log("Post-backup device revocation: stale roster refused, target empty, receipt matched");
  approve("restore", { ...approval, restrictionsHash: staleApproval.receiptSha256 });
  save(config, { ...restore, witness: stale });
  run("restore", dest.env, "RESTRICTIONS_CHANGED");
  assert(!existsSync(quarantine));
  console.log("Valid but mismatched restriction proof blocked before any target file");
  approve("restore", { ...approval, restrictionsHash: membershipApproval.receiptSha256 });
  save(config, { ...restore, witness: membershipWitness });
  run("restore", dest.env, "RESTRICTIONS_CHANGED");
  assert(!existsSync(quarantine));
  console.log("Membership departure alone blocks a stale transfer");
  approve("restore", { ...approval, restrictionsHash: roomApproval.receiptSha256 });
  save(config, { ...restore, witness: roomWitness });
  run("restore", dest.env, "RESTRICTIONS_CHANGED");
  assert(!existsSync(quarantine));
  console.log("Withdrawn room device admission blocks transfer before the MLS removal commit");
  approve("restore", { ...approval, restrictionsHash: policyApproval.receiptSha256 });
  save(config, { ...restore, witness: policyWitness });
  run("restore", dest.env, "RESTRICTIONS_CHANGED");
  assert(!existsSync(quarantine));
  console.log("S3.3 cloud policy change alone also blocks stale restore");
  approve("restore", { ...approval, restrictionsHash: taskApproval.receiptSha256 });
  save(config, { ...restore, witness: taskWitness });
  run("restore", dest.env, "RESTRICTIONS_CHANGED");
  assert(!existsSync(quarantine));
  console.log("S4.4 background refusal changes block stale restore");
  approve("restore", { ...approval, restrictionsHash: hash("old") });
  save(config, restore);
  run("restore", dest.env, "STALE_WITNESS");
  approve("restore", { ...approval, target: uuid() });
  run("restore", dest.env, "TRANSFER_DISABLED");
  if (src.env.FILE_BACKEND === "s3")
    for (const child of backends) {
      if (child.connected) child.disconnect();
    }
  for (const path of [src.env.FILE_ROOT, assets, secondary]) {
    for (let attempt = 0; ; attempt++) {
      try {
        renameSync(path, `${path}-disconnected`);
        break;
      } catch (error) {
        if (
          process.platform !== "win32" ||
          !["EPERM", "EBUSY"].includes(error.code) ||
          attempt >= 5
        )
          throw error;
        await new Promise((resolve) => setTimeout(resolve, 100 * (attempt + 1)));
      }
    }
  }
  // Explicitly disable the source databases and close our own query handles.
  const maintenance = await pgClient(base);
  for (const db of Object.keys(input).map((name) => src[name])) {
    const name = (await db.query("SELECT current_database() AS name")).rows[0].name;
    assert(name.startsWith(`${prefix}_source_`));
    await maintenance.query(`ALTER DATABASE ${name} ALLOW_CONNECTIONS false`);
    await db.end();
  }
  // Fail inside COPY while the restore-only trigger changes are active.
  // A rolled-back attempt must leave neither an identity nor a disabled trigger.
  if (dest.env.FILE_BACKEND === "local") {
    await dest.hotel.query("ALTER TABLE device_identity ADD CONSTRAINT reject_copy CHECK (false)");
    try {
      approve("restore", approval);
      save(config, restore);
      run("restore", dest.env, "DATABASE_ERROR");
      assert.equal((await dest.hotel.query("SELECT id FROM device_identity")).rowCount, 0);
      assert.equal((await dest.hotel.query("SELECT id FROM traveler")).rowCount, 0);
      assert.equal(
        (
          await dest.hotel.query(
            "SELECT 1 FROM pg_trigger WHERE (tgrelid,tgname) IN (('device_identity'::regclass,'secure_device_change'),('journal'::regclass,'journal_sizes'),('traveler'::regclass,'recovery_profiles')) AND tgenabled='O'",
          )
        ).rowCount,
        3,
      );
      console.log("Device COPY failure rolled back, journal/profile/trust triggers still active");
    } finally {
      await dest.hotel.query("ALTER TABLE device_identity DROP CONSTRAINT reject_copy");
    }
  }
  const restored = await gateway(dest.env, exported.package, false, {
    ...restore,
    package: join(work, "staged"),
  });
  assert.equal(restored.quarantined, true);
  const marker = join(quarantine, "RESTORED-QUARANTINED.json");
  assert.equal(restored.package, exported.package);
  assert.equal(restored.target, target);
  assert.equal(restored.instance, instance);
  assert.deepEqual(read(marker), restored);
  checkRestoreReceipt(restored.migration, restored);
  assert.deepEqual(await trustedDevices(dest.hotel), [enrolled]);
  assert.deepEqual(
    (
      await dest.hotel.query("SELECT state FROM device_identity WHERE id=$1 AND traveler_id=$2", [
        revokedAfterBackup,
        actor,
      ])
    ).rows,
    [{ state: "revoked" }],
  );
  console.log("Fresh roster, revoked device, package, quarantine and restore receipt matched");
  assert.deepEqual(
    (
      await dest.hotel.query(
        "SELECT m.device_id FROM mls_group_member m JOIN mls_group g ON m.group_id=g.id JOIN device_identity d ON d.id=m.device_id CROSS JOIN hotel_instance h WHERE m.group_id=$1 AND g.data_epoch=h.epoch AND d.state='trusted' AND m.removed_epoch IS NULL",
        [group],
      )
    ).rows,
    [{ device_id: enrolled }],
  );
  assert.equal(
    (
      await dest.hotel.query("SELECT 1 FROM device_identity WHERE id=$1 AND state='revoked'", [
        departed,
      ])
    ).rowCount,
    1,
  );
  assert.equal((await dest.hotel.query("SELECT 1 FROM mls_key_package")).rowCount, 0);
  const delivered = await dest.hotel.query(
    "SELECT seq,ciphertext FROM mls_delivery WHERE id=$1 AND group_id=$2 AND transport_group=$2 AND sender_device=$3 AND source_id IS NULL",
    [delivery, group, enrolled],
  );
  assert.equal(delivered.rowCount, 1);
  assert.deepEqual(delivered.rows[0].ciphertext, envelope);
  await checkManagedRoom(dest.hotel, roomReceipt, [enrolled], true);
  const { rows: sequence } = await dest.hotel.query(
    "SELECT last_value,is_called FROM mls_delivery_seq_seq",
  );
  assert.equal(sequence[0].is_called, true);
  assert(BigInt(sequence[0].last_value) >= BigInt(delivered.rows[0].seq));
  assert(BigInt(sequence[0].last_value) >= BigInt(roomReceipt.seq));
  assert.deepEqual(
    (
      await dest.hotel.query(
        "SELECT key_version,revoked_at IS NOT NULL AS retired FROM sync_object_key",
      )
    ).rows,
    [{ key_version: "2", retired: true }],
  );
  assert.equal(
    (
      await dest.hotel.query(
        "SELECT 1 FROM verify_job WHERE id=$1 AND status='cancelled' AND finished IS NOT NULL",
        [outstandingJob],
      )
    ).rowCount,
    1,
  );
  assert.equal(
    (
      await dest.hotel.query("SELECT 1 FROM verify_job WHERE id=$1 AND status='completed'", [
        completedJob,
      ])
    ).rowCount,
    1,
  );
  console.log("Current membership, retired sync key, cancelled work and one-shot exclusion OK");
  assert.equal(
    (
      await dest.hotel.query(
        "SELECT id FROM device_identity WHERE id=$1 AND traveler_id=$2 AND state='trusted'",
        [enrolled, actor],
      )
    ).rowCount,
    1,
  );
  await dest.hotel.query("BEGIN");
  try {
    const another = uuid();
    await addIdentity(dest.hotel, another);
    assert.deepEqual(await trustedDevices(dest.hotel), [enrolled, another].sort());
    await checkManagedRoom(dest.hotel, roomReceipt, [enrolled], true);
    await dest.hotel.query("UPDATE device_identity SET state='revoked' WHERE id=$1", [enrolled]);
    await checkManagedRoom(dest.hotel, roomReceipt, [], true);
    assert.equal(
      (await dest.hotel.query("SELECT 1 FROM secure_room_device WHERE device=$1", [enrolled]))
        .rowCount,
      0,
    );
    console.log("After takeover, new devices have no room history and revocation clears admission");
  } finally {
    await dest.hotel.query("ROLLBACK");
  }

  await verifyBilling(dest.hotel);
  assert.equal(restored.checkpoints, inventory.length);
  for (const o of [original, thumb])
    assert.equal(hash(readFileSync(join(dest.env.FILE_ROOT, o.key.slice(0, 2), o.key))), o.hash);
  assert.equal((await dest.hotel.query("SELECT epoch FROM hotel_instance")).rows[0].epoch, "2");
  assert.equal(
    (await dest.hotel.query("SELECT * FROM checkpoint_mirror")).rowCount,
    inventory.length,
  );
  const restoredPoints = (
    await dest.hotel.query(
      "SELECT c.id, c.slot, c.locked, s.document, s.checksum FROM checkpoint c " +
        "JOIN checkpoint_seal s ON s.point=c.id JOIN checkpoint_mirror m ON m.point=c.id " +
        "WHERE m.document=s.document AND m.checksum=s.checksum ORDER BY c.id",
    )
  ).rows;
  assert.deepEqual(restoredPoints, inventory);
  assert.equal((await dest.hotel.query("SELECT * FROM device_challenge")).rowCount, 0);
  assert.equal((await dest.hotel.query("SELECT * FROM restore_review")).rowCount, 0);
  const card = await dest.hotel.query(
    "SELECT c.member,c.avatar,c.joined FROM app_member m JOIN member_card c USING(dream,account,member) WHERE m.dream=$1 AND m.account=$2",
    [dream, actor],
  );
  assert.deepEqual(card.rows, [{ member: memberAlias, avatar: "moon", joined: true }]);
  console.log("Member alias, membership and profile choice survived transfer");
  const pending = await dest.hotel.query(
    "SELECT blocked,pending_until,revision FROM background_choice WHERE actor=$1 AND dream=$2",
    [actor, dream],
  );
  assert.equal(pending.rowCount, 1);
  assert.equal(pending.rows[0].blocked, true);
  assert.equal(pending.rows[0].pending_until, null);
  assert.notEqual(pending.rows[0].revision, reviewRevision);
  assert.equal((await dest.hotel.query("SELECT 1 FROM background_execution")).rowCount, 0);
  console.log("S4.4 preserved block, reset review, discarded execution");
  for (const name of [
    "cloud_login",
    "cloud_run",
    "cloud_prompt",
    "cloud_run_preference",
    "managed_subscription",
    "upload_consent",
    "member_invite",
  ]) {
    assert.equal((await dest.hotel.query(`SELECT 1 FROM ${name}`)).rowCount, 0);
  }
  console.log("S2.5 no prior upload approval on restored instance");
  assert.equal(
    (await dest.hotel.query("SELECT 1 FROM cloud_preference WHERE actor=$1 AND epoch=1", [actor]))
      .rowCount,
    1,
  );
  assert.equal(
    (
      await dest.hotel.query(
        "SELECT 1 FROM cloud_preference p JOIN hotel_instance h ON p.epoch=h.epoch",
      )
    ).rowCount,
    0,
  );
  console.log(
    "Restored privacy: discarded visits, prompts, active choices and subscriptions. Old object consent fenced by epoch",
  );
  assert.equal((await dest.rauthy.query("SELECT * FROM sessions")).rowCount, 0);
  if (services) await verifyProfiles(work, dest, quarantine);
  else assert.equal((await dest.rauthy.query("SELECT * FROM people")).rowCount, 1);
  assert(existsSync(marker));
  await takeover(dest, builder, captured);
  const beforeRetry = await targetDigests(dest, marker, [original, thumb]);
  const retry = join(work, "retry");
  const denied = approve("restore", approval);
  save(config, { ...restore, assets: retry });
  run("restore", dest.env, "TARGET_DATABASE_NOT_EMPTY");
  checkRestoreReceipt(denied.generation, null, "TARGET_DATABASE_NOT_EMPTY");
  assert(!existsSync(retry));
  assert.deepEqual(await targetDigests(dest, marker, [original, thumb]), beforeRetry);
  console.log("Nonempty rejection: tables, identity, files, quarantine unchanged, receipt matched");
  console.log(
    "Source disabled, isolated restore, payload, thumbnail, seals, ephemeral exclusion and nonempty refusal OK",
  );
} finally {
  for (const child of backends) if (child.connected) child.disconnect();
  await Promise.allSettled(clients.map((client) => client.end()));
}
