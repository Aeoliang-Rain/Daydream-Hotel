import assert from "node:assert/strict";
import { location, validLocation } from "../sdk/dist/location.js";
import { signedExample } from "../verify-sessions.mjs";

// Signed policy probes only. The verifier never requests device data.
export async function verifyLocation(args) {
  const { rpc, db } = args;
  const ctx = await signedExample(args, "location", "定位授权试用");
  const { dream, digest } = ctx;
  const call = (command, data, status = 200) => rpc(command, data, "traveler", status, "alice");
  await call("allowProgram", { dream, digest, allow: ["localCompute"] });
  const { epoch, result } = await call("open", ctx);
  ctx.epoch = epoch;
  const row = result.location[0];
  assert(validLocation(result));
  for (const invalid of [
    { ...row, layer: "wrong" },
    { ...row, precision: [] },
    { ...row, precision: ["precise", "precise"] },
    { ...row, modes: ["listen"] },
    { ...row, purpose: " " },
    { ...row, record: true },
  ]) {
    assert(!validLocation({ ...result, location: [invalid] }));
  }
  assert.equal(location.once("coarse").name, "location.once");
  assert.equal(location.watch({ mode: "foreground", precision: "precise" }).name, "location.watch");
  const probe = (mode, precision, status = 200, extra = {}) =>
    call(
      "check",
      {
        ...ctx,
        validationOnly: true,
        locationProbe: { source: "main", mode, precision, ...extra },
      },
      status,
    );
  const policy = async (command, data, product = "admin") => {
    const { revision } = await rpc("sdkPolicy", { dream }, product);
    return rpc(command, { ...data, dream, revision }, product);
  };
  const set = (cap, mode) => policy("setSdkPolicy", { cap, mode, rules: [] });
  for (const mode of ["once", "foreground"]) {
    for (const precision of ["coarse", "precise"]) {
      const status = await probe(mode, precision);
      assert.deepEqual(Object.keys(status.result).sort(), [
        "allowed",
        "locationIntervalMs",
        "revision",
      ]);
      assert.equal(status.result.allowed, true);
      assert.equal(status.result.locationIntervalMs, 1000);
    }
  }
  await probe("background", "coarse", 403);
  await probe("once", "precise", 403, { source: "forged" });
  await probe("once", "precise", 400, { latitude: 0 });
  await probe("once", "other", 403);
  await call(
    "check",
    {
      ...ctx,
      epoch: epoch - 1,
      locationProbe: { source: "main", mode: "once", precision: "coarse" },
    },
    409,
  );
  const coarse = (await probe("once", "coarse")).result.revision;
  const precise = (await probe("once", "precise")).result.revision;
  await set("locationPrecise", "disabled");
  await probe("once", "coarse");
  await probe("once", "precise", 403);
  await set("locationPrecise", "open");
  assert.equal((await probe("once", "coarse")).result.revision, coarse);
  assert.notEqual((await probe("once", "precise")).result.revision, precise);
  await set("locationForeground", "disabled");
  await probe("once", "coarse");
  await probe("foreground", "coarse", 403);
  await set("locationForeground", "open");
  await set("locationBackground", "open");
  const previous = (await probe("background", "coarse")).result.revision;
  const actor = (await call("me", {})).id;
  const {
    rows: [{ member }],
  } = await db.query("select member from app_member where account=$1 and dream=$2", [actor, dream]);
  await policy("setQuota", {
    scope: "dream",
    target: dream,
    runtime: { locationIntervalMs: 5000 },
  });
  await policy(
    "setQuota",
    { scope: "member", target: member, runtime: { locationIntervalMs: 9000 } },
    "studio",
  );
  assert.equal((await call("check", { ...ctx, limits: true })).result.locationIntervalMs, 9000);
  const current = (await probe("background", "coarse")).result;
  assert.equal(current.locationIntervalMs, 9000);
  assert.notEqual(current.revision, previous);
  await set("locationBackground", "disabled");
  await probe("background", "coarse", 403);
  await call("revoke", { dream, cap: "open" });
  await probe("once", "coarse", 403);
  console.log(
    "Location: signed modes, coarse/precise independence, default background denial, metadata only, dynamic floors and revocation OK",
  );
}
