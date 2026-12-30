import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { verifyProgram } from "./sdk/dist/program.js";
import { fixtureSource } from "./checks/verify-source.mjs";
export async function verifyBackground({ db, rpc, builder, instance }) {
  const slug = "bgnotes";
  const source = fixtureSource(db, slug);
  const { id: dream } = await rpc(
    "create",
    { slug, title: "后台计时簿", summary: "后台授权测试", category: "工作", source },
    "studio",
  );
  const pkg = JSON.parse(readFileSync(new URL("./fixtures/programs/notes/dream.json", import.meta.url)));
  Reflect.deleteProperty(pkg.requirements, "localState");
  pkg.resources = [];
  const target = {
    source: "main",
    module: "notebook",
    action: "notes.list",
    version: 1,
    mode: "limited",
  };
  const long = { ...target, mode: "long" };
  pkg.background = [
    { ...target, purpose: "定期统计笔记数量" },
    { ...long, purpose: "在酒店运行期间统计笔记数量" },
  ];
  const hash = (x) => createHash("sha256").update(x).digest("hex");
  const trip = (x) =>
    Array.isArray(x)
      ? x.map(trip)
      : x && typeof x === "object"
        ? Object.fromEntries(
            Object.keys(x)
              .sort()
              .map((k) => [k, trip(x[k])]),
          )
        : x;
  const publish = async (body, base = null, policy = "compatible") => {
    const descriptor = structuredClone(body);
    for (const layer of Object.values(descriptor.layers)) Reflect.deleteProperty(layer, "body");
    const digest = hash(JSON.stringify(trip(descriptor)));
    await verifyProgram(body, digest);
    const revision = randomBytes(32).toString("hex");
    const sig = sign(
      null,
      Buffer.from(["ddh-program-v1", instance, dream, revision, source, digest].join("\n")),
      builder.privateKey,
    );
    await rpc("queue", { dream, revision }, "studio");
    await db.query(
      "INSERT INTO edition(dream_id,digest,version,revision,sdk,manifest,signature) VALUES($1,$2,$3,$4,5,$5,$6)",
      [dream, digest, body.version, revision, body, sig],
    );
    await db.query(
      "UPDATE build_job SET status='verified',digest=$1 WHERE dream_id=$2 AND revision=$3",
      [digest, dream, revision],
    );
    await rpc("publish", { dream, digest, base, policy }, "studio");
    return {
      dream,
      digest,
      version: body.version,
      sdk: 5,
      protocolVersion: 5,
      manifestVersion: 1,
      hostSdkVersion: "0.5.1",
      source: "main",
    };
  };

  const loaded = await publish(pkg);
  const settings = (op, data = {}, status = 200, subject = "alice") =>
    rpc("backgroundSettings", { op, ...data }, "traveler", status, subject);
  const alice = randomUUID();
  const bob = randomUUID();
  let epoch;
  for (const user of ["alice", "bob"]) {
    await rpc("allowProgram", { ...loaded, allow: ["localCompute"] }, "traveler", 200, user);
    epoch = (await rpc("open", loaded, "traveler", 200, user)).epoch;
  }
  const invoke = async (probe, status = 200, session = alice) => {
    const res = await rpc(
      "backgroundRun",
      { ...loaded, epoch, backgroundProbe: probe },
      "traveler",
      status,
      session === bob ? "bob" : "alice",
      undefined,
      session,
    );
    if (!res.error) assert.ok(res.computeLimits?.computeSlots > 0);
    return res.error || res.result;
  };
  const review = (x = target, status = 200, session = alice) =>
    invoke({ ...x, op: "review" }, status, session);
  const start = (r, status = 200, session = alice, x = target) =>
    invoke({ ...x, op: "start", review: r.review }, status, session);
  const tick = (id, op = "step", step = 0, status = 200, session = alice, x = target) =>
    invoke({ ...x, id, op, step, bytes: 6 }, status, session);
  const admin = async (cmd, data) => {
    const { revision } = await rpc("sdkPolicy", {}, "admin");
    await rpc(cmd, { revision, ...data }, "admin");
  };
  const policy = (cap, mode) => admin("setSdkPolicy", { cap, mode, rules: [] });
  await review(long, 403);
  const probe = await invoke({ ...target, op: "limits" });
  assert.equal(probe.review, undefined);
  assert.equal(
    (await db.query("SELECT 1 FROM background_choice WHERE dream=$1", [dream])).rowCount,
    0,
  );
  await settings("block", { dream });
  await invoke({ ...target, op: "limits" }, 403);
  await review(target, 403);
  await settings("unblock", { dream });
  const timedOut = await review();
  await db.query(
    "UPDATE background_choice SET pending_until=now()-interval '1 second' WHERE dream=$1",
    [dream],
  );
  await start(timedOut, 409);
  const status = await invoke({ ...target, op: "limits" });
  assert.equal(status.review, undefined);
  const snapshot = await rpc("check", { ...loaded, epoch, limits: true });
  assert.equal(snapshot.result.backgroundSeconds, 180);
  await review({ ...target, action: "notes.remove" }, 403);
  await review({ ...target, module: "other" }, 403);
  const principal = (
    await db.query(
      "select member from app_member where dream=$1 and account=(select id from traveler where subject='alice')",
      [dream],
    )
  ).rows[0].member;
  const studio = async (cmd, data) => {
    const { revision } = await rpc("sdkPolicy", { dream }, "studio");
    await rpc(cmd, { dream, revision, ...data }, "studio");
  };
  await studio("setSdkPolicy", {
    cap: "backgroundTask",
    mode: "open",
    rules: [{ who: { Person: principal }, effect: "Deny" }],
  });
  await review(target, 403);
  await studio("setSdkPolicy", { cap: "backgroundTask", mode: "open", rules: [] });
  await studio("setQuota", {
    scope: "member",
    target: principal,
    runtime: { backgroundSeconds: 35, backgroundIntervalMs: 6000 },
  });
  assert.equal((await review()).seconds, 35);
  assert.equal((await review()).intervalMs, 6000);
  await studio("setQuota", { scope: "member", target: principal, runtime: null });
  const initial = await review();
  assert.equal(initial.seconds, 180);
  const simultaneous = await Promise.all([start(initial, [200, 409]), start(initial, [200, 409])]);
  assert.equal(simultaneous.filter((x) => x === "BACKGROUND_CHANGED").length, 1);
  const live = simultaneous.find((x) => x.id);
  await tick(live.id);
  await tick(live.id, "step", 0, 409);
  await tick(live.id, "finish", 0, 409, randomUUID());
  await tick(live.id, "finish");
  await tick(live.id, "finish", 0, 409);
  assert.equal((await settings("list"))[0].bytes, 12);
  const bobTask = await start(await review(target, 200, bob), 200, bob);
  await settings("stop", { dream, id: bobTask.id }, 409);
  await settings("stop", { dream, id: live.id });
  await tick(live.id, "step", 1, 409);
  await tick(bobTask.id, "step", 0, 200, bob);
  await settings("stop", { dream, id: bobTask.id }, 200, "bob");
  const stale = await review();
  await settings("block", { dream });
  await review(target, 403);
  await settings("unblock", { dream });
  await start(stale, 409);
  await admin("setQuota", {
    scope: "person",
    target: (await rpc("me")).id,
    runtime: { backgroundSeconds: 1, backgroundIntervalMs: 3000 },
  });
  const short = await review();
  assert.equal(short.seconds, 1);
  assert.equal(short.intervalMs, 3000);
  const one = await start(short);
  await tick(one.id);
  await db.query(
    "UPDATE background_execution SET deadline=clock_timestamp()-interval '1 second' WHERE id=$1",
    [one.id],
  );
  await tick(one.id, "finish", 0, 409);
  await policy("backgroundLong", "open");
  const foreign = await review(long);
  assert.equal(foreign.seconds, null);
  const ongoing = await start(foreign, 200, alice, long);
  await tick(ongoing.id, "step", 0, 200, alice, long);
  await policy("backgroundLong", "disabled");
  await tick(ongoing.id, "finish", 0, 403, alice, long);
  assert.deepEqual(await settings("list"), []);
  await policy("backgroundLong", "open");
  await tick(ongoing.id, "finish", 0, 409, alice, long);
  await policy("backgroundLong", "disabled");
  await admin("setQuota", { scope: "person", target: (await rpc("me")).id, runtime: null });
  const final = await start(await review());
  await tick(final.id);
  await rpc("revoke", { dream, cap: "open" });
  await tick(final.id, "finish", 0, 403);
  assert.deepEqual(await settings("list"), []);
  console.log(
    "PASS BACKGROUND signed declaration, long default off, concurrent and stale decisions, task, login, account, stop, deny, timeout, limit, policy and execution revoked",
  );
}
