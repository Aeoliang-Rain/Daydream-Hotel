import { strict as assert } from "node:assert";
import { createHash, sign } from "node:crypto";
import { readFileSync } from "node:fs";
// Exercise the real authenticated hotel route with a short-lived test signer.
import { fixtureSource } from "./checks/verify-source.mjs";

function canonical(v) {
  if (Array.isArray(v)) return v.map(canonical);
  if (v && typeof v === "object")
    return Object.fromEntries(
      Object.keys(v)
        .sort()
        .map((k) => [k, canonical(v[k])]),
    );
  return v;
}
function digest(pkg) {
  const meta = structuredClone(pkg);
  for (const layer of Object.values(meta.layers)) layer.body = undefined;
  return createHash("sha256")
    .update(JSON.stringify(canonical(meta)))
    .digest("hex");
}

export async function verifyVault({ rpc, db, builder, instance }) {
  const initial = await rpc("vaultPolicy", {}, "studio");
  assert.deepEqual(initial.rule, { mode: "timed" });
  await rpc("vaultPolicy", {}, "traveler", 403);
  for (const product of ["traveler", "studio"]) await rpc("setVaultPolicy", initial, product, 403);
  const set = (snapshot, rule, status = 200) =>
    rpc("setVaultPolicy", { policy: rule, revision: snapshot.revision }, "admin", status);
  await set(initial, { mode: "timed", idleSeconds: 301 }, 400);
  const each = await set(initial, { mode: "each" });
  assert.equal(each.revision, initial.revision + 1);
  assert.equal((await set(initial, initial.rule, 409)).error, "STALE_VAULT_POLICY");
  const pkg = JSON.parse(
    readFileSync(new URL("./fixtures/programs/conductor/dream.json", import.meta.url), "utf8"),
  );
  pkg.resources = [
    {
      id: "journal",
      kind: "database",
      location: "local",
      label: "旅行手记",
      access: "owner",
      classification: "ordinary",
      encrypted: true,
      verification: { mode: "timed" },
    },
  ];
  const source = fixtureSource(db, "vault-qa");
  const { id: dream } = await rpc(
    "create",
    { slug: "vault-qa", title: "本机手记", summary: "验证本机加密仓", category: "效率", source },
    "studio",
  );
  const h = digest(pkg);
  const revision = "6a".repeat(32);
  const signature = sign(
    null,
    Buffer.from(["ddh-program-v1", instance, dream, revision, source, h].join("\n")),
    builder.privateKey,
  );
  await rpc("queue", { dream, revision }, "studio");
  await db.query(
    "insert into edition(dream_id,digest,version,revision,sdk,manifest,signature) values($1,$2,$3,$4,5,$5,$6)",
    [dream, h, pkg.version, revision, pkg, signature],
  );
  await db.query("update build_job set status='verified',digest=$1 where dream_id=$2", [h, dream]);

  const release = { dream, digest: h, policy: "compatible" };
  assert.equal((await rpc("publish", release, "studio", 409)).error, "VAULT_VERIFY_EACH_REQUIRED");
  const timed = await set(each, { mode: "timed", idleSeconds: 150, maxSeconds: 360 });
  await rpc("publish", release, "studio");
  const ctx = {
    dream,
    digest: h,
    version: pkg.version,
    sdk: 5,
    protocolVersion: 5,
    manifestVersion: 1,
    hostSdkVersion: "0.6.0",
    source: pkg.defaultFrontend,
  };
  await rpc("allowProgram", { dream, digest: h, allow: [] }, "traveler", 409);
  await rpc("allowProgram", { dream, digest: h, allow: ["localCompute", "localState"] });
  const opened = await rpc("open", ctx);
  assert.deepEqual(opened.vaultPolicy, timed);
  const strict = await set(timed, each.rule);
  const checked = await rpc("check", { ...ctx, epoch: opened.epoch, validationOnly: true });
  assert.deepEqual(checked.vaultPolicy, strict);
  assert.deepEqual(await rpc("vaultPolicy", {}, "studio"), strict);
  await set(strict, initial.rule);
  assert.equal(
    (await db.query("SELECT count(*)::int AS n FROM event_log WHERE action='setVaultPolicy'"))
      .rows[0].n,
    4,
  );
  console.log(
    "vault policy: role isolation, signed release, strict policy, revision race, refreshed session and audit passed",
  );
}
