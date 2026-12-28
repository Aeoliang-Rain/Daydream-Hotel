// Disposable signed publication and synthetic identities from check-recovery only.
import assert from "node:assert/strict";
import { createHash, randomBytes, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { fixtureSource } from "../checks/verify-source.mjs";
const canonical = (v) =>
  Array.isArray(v)
    ? v.map(canonical)
    : v && typeof v === "object"
      ? Object.fromEntries(
          Object.keys(v)
            .sort()
            .map((k) => [k, canonical(v[k])]),
        )
      : v;

export async function verifyMembers({
  db,
  rpc,
  studio,
  admin,
  instance,
  alice,
  bob,
  carol,
  builder,
  start,
  stop,
}) {
  const create = async (slug) => {
    const source = fixtureSource(db, slug);
    const { id: dream } = await studio("create", {
      slug,
      title: "名录",
      summary: "选择",
      category: "交流",
      source,
    });
    return { source, dream };
  };
  const publish = async ({ source, dream }, base) => {
    const version = base ? "2.0.0" : "1.0.0";
    const manifest = JSON.parse(
      readFileSync(new URL("../examples/keepsake/dream.json", import.meta.url), "utf8"),
    );
    Object.assign(manifest, {
      version,
      resources: [],
      members: [{ layer: "main", directory: true, select: true }],
    });
    manifest.requirements.required = ["content.read"];
    manifest.requirements.localState = undefined;
    const meta = structuredClone(manifest);
    for (const layer of Object.values(meta.layers)) layer.body = undefined;
    const digest = createHash("sha256")
      .update(JSON.stringify(canonical(meta)))
      .digest("hex");
    const revision = randomBytes(20).toString("hex");
    const signature = sign(
      null,
      Buffer.from(["ddh-program-v1", instance, dream, revision, source, digest].join("\n")),
      builder.privateKey,
    );
    await db.query(
      "INSERT INTO edition(dream_id,digest,version,revision,sdk,manifest,signature) VALUES($1,$2,$3,$4,5,$5,$6)",
      [dream, digest, version, revision, manifest, signature],
    );
    await db.query(
      "INSERT INTO build_job(dream_id,digest,revision,status) VALUES($1,$2,$3,'verified')",
      [dream, digest, revision],
    );
    const pkg = {
      dream,
      digest,
      version,
      sdk: 5,
      manifestVersion: 1,
      protocolVersion: 5,
      hostSdkVersion: "0.5.1",
    };
    await studio("publish", { ...pkg, base, policy: "compatible" });
    return pkg;
  };
  const app = await create("members");
  const first = await publish(app);
  const other = await publish(await create("elsewhere"));
  const grant = async (pkg, user) =>
    rpc(
      "allowProgram",
      { dream: pkg.dream, digest: pkg.digest, allow: ["localCompute", "read"] },
      "traveler",
      200,
      user,
    );
  const open = async (pkg, user) => {
    await grant(pkg, user);
    const { epoch } = await rpc("open", pkg, "traveler", 200, user);
    return { ...pkg, epoch };
  };
  const as = async (ctx, user, op, params = {}, status = 200) => {
    const result = (
      await rpc(
        "check",
        { ...ctx, memberProbe: { source: "main", op, ...params } },
        "traveler",
        status,
        user,
      )
    ).result;
    if (status === 200)
      for (const secret of [alice, bob, carol, "alice", "bob", "carol"])
        assert(!JSON.stringify(result).includes(secret));
    return result;
  };
  const own = (ctx, user) => as(ctx, user, "me");
  const edit = (user, op, opts = {}, status = 200) =>
    rpc(
      "memberSettings",
      { dream: first.dream, change: { op, ...opts } },
      "traveler",
      status,
      user,
    );
  const a = await open(first, "alice");
  const alt = await open(other, "alice");
  const one = await own(a, "alice");
  assert.deepEqual(Object.keys(one), ["member"]);
  assert.notEqual((await own(alt, "alice")).member, one.member);
  await as(a, "alice", "list", { source: "large" }, 403);
  await as({ ...a, epoch: a.epoch + 1 }, "alice", "me", {}, 409);
  assert.deepEqual((await as(a, "alice", "list")).items, [one]);
  await grant(first, "carol");
  assert.deepEqual((await as(a, "alice", "list")).items, [one]);
  await as(a, "carol", "list", {}, 403);
  const issue = async () => (await edit("bob", "issue")).code;
  const canceled = await issue();
  await edit("bob", "cancel");
  await as(a, "alice", "choose", { code: canceled }, 404);
  const expired = await issue();
  await db.query("UPDATE member_invite SET expires=now()-interval '1 second'");
  await as(a, "alice", "choose", { code: expired }, 404);
  const code = await issue();
  await as(alt, "alice", "choose", { code }, 404);
  const chosen = await as(a, "alice", "choose", { code });
  assert.deepEqual(Object.keys(chosen), ["member"]);
  await as(a, "alice", "choose", { code }, 404);
  assert.deepEqual((await as(a, "alice", "list")).items, [one]);
  assert.equal(
    (await db.query("SELECT 1 FROM app_member WHERE dream=$1 AND account=$2", [a.dream, bob]))
      .rowCount,
    0,
  );
  console.log(
    "Members: distinct aliases, no join on launch grant, code cancellation, expiry, replay and wrong dream rejected; chosen non-member stays out",
  );
  const b = await open(first, "bob");
  assert.deepEqual(await own(b, "bob"), chosen);
  const guest = async () =>
    (await as(a, "alice", "list")).items.find((i) => i.member === chosen.member);
  assert.deepEqual(await guest(), chosen);
  const share = async (fields) =>
    edit("bob", "share", {
      revision: (await edit("bob", "status")).revision,
      digest: b.digest,
      nickname: false,
      name: "B",
      ...fields,
    });
  await share({ avatar: "moon" });
  assert.deepEqual(await guest(), { ...chosen, avatar: "moon" });
  await share({ nickname: true });
  assert.deepEqual(await guest(), { ...chosen, nickname: "B" });
  const stale = await edit("bob", "status");
  await edit("bob", "withdraw");
  assert.deepEqual(await guest(), chosen);
  await edit(
    "bob",
    "share",
    { revision: stale.revision, digest: b.digest, nickname: true, name: "B" },
    409,
  );
  await share({ avatar: "star", nickname: true });
  const picker = await as(a, "alice", "picker");
  assert.deepEqual(picker.items, [{ ...chosen, nickname: "B", avatar: "star" }]);
  let revision = (await admin("sdkPolicy")).revision;
  const policy = async (cap, mode) => {
    revision = (await admin("setSdkPolicy", { cap, mode, rules: [], revision })).revision;
  };
  await policy("memberProfile", "disabled");
  assert.deepEqual(await guest(), chosen);
  await policy("memberProfile", "open");
  await policy("memberDirectory", "disabled");
  await as(a, "alice", "list", {}, 403);
  await policy("memberDirectory", "open");
  await policy("memberSelect", "disabled");
  await as(a, "alice", "choose", chosen, 403);
  await policy("memberSelect", "open");
  await rpc("revoke", { dream: a.dream, cap: "open" }, "traveler", 200, "bob");
  assert.equal(await guest(), undefined);
  await as(a, "alice", "choose", chosen, 404);
  const renewed = await open(first, "bob");
  assert.deepEqual(await own(renewed, "bob"), chosen);
  assert.deepEqual(await guest(), chosen);
  console.log(
    "Members: independent nickname/avatar, layer and policy gates, revoke while selecting, leaving and rejoining with same ID but without personal grants",
  );
  await stop();
  await start();
  assert.deepEqual(await own(await open(first, "alice"), "alice"), one);
  await share({ avatar: "whale" });
  const superseded = await issue();
  const updated = await publish(app, first.digest);
  const next = await open(updated, "alice");
  assert.deepEqual(await own(next, "alice"), one);
  assert.deepEqual(await as(next, "alice", "choose", chosen), chosen);
  await as(next, "alice", "choose", { code: superseded }, 404);
  assert.equal((await edit("bob", "status")).avatar, null);
  console.log(
    "Members: service restart, re-login and signed upgrade retain identity without exposing global UUIDs or earlier profile grants",
  );
}
