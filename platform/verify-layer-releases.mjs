// Exercise the real queue and signing key. A release changes the whole
// graph atomically even when the version label stays the same.
import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { verifyProgram } from "./sdk/dist/program.js";

export async function verifyLayerReleases({ files, origin, dev, travel, build, accept }) {
  const source = `${origin}/example/journey`;
  const { id: dream } = await dev.create({
    slug: "relay",
    title: "旅途打卡簿",
    category: "旅行",
    summary: "设备记录与酒店积分",
    source,
  });
  const original = JSON.parse(
    readFileSync(new URL("./fixtures/programs/relay/dream.json", import.meta.url)),
  );
  const revision = async (pkg, status) => {
    const key = randomBytes(32).toString("hex");
    files.set(key, pkg);
    return build(dream, key, status);
  };
  const context = (digest) => ({
    dream,
    digest,
    version: original.version,
    sdk: 5,
    protocolVersion: 5,
    manifestVersion: 1,
    hostSdkVersion: "0.6.0",
  });
  const consent = (digest) =>
    travel("allowProgram", { dream, digest, allow: ["localCompute", "localState"] });
  const open = async (digest) => {
    const x = await travel("open", context(digest));
    assert.ok(!x.result.layers.issuer.body);
    await verifyProgram(x.result, digest);
    return x;
  };
  const prior = await revision(original);
  assert.equal(
    prior,
    JSON.parse(readFileSync(new URL("./fixtures/programs/relay/dream.lock.json", import.meta.url)))
      .packageManifestDigest,
  );
  await dev.publish(dream, prior, null, "compatible");
  await accept(travel, dream, prior, original.version);
  await consent(prior);
  const baseline = await open(prior);
  assert.equal(baseline.result.defaultFrontend, "main");
  for (const layer of ["main", "brief", "issuer", "notebook"]) {
    const broken = structuredClone(original);
    broken.layers[layer].sha256 = "0".repeat(64);
    await revision(broken, "invalid");
  }
  const incompatible = structuredClone(original);
  incompatible.layers.brief.requires.issuer = 99;
  await revision(incompatible, "invalid");
  assert.deepEqual((await open(prior)).result, baseline.result);
  const compact = structuredClone(original);
  compact.defaultFrontend = "brief";
  const next = await revision(compact);
  assert.notEqual(prior, next);
  await dev.publish(dream, next, prior, "compatible");
  assert.equal((await travel("check", context(prior))).state, "UPDATE_AVAILABLE");
  const permissions = async () => (await travel("permissions", { dream })).sort();
  assert.deepEqual(await permissions(), ["localCompute", "localState", "open"]);
  await accept(travel, dream, next, original.version);
  assert.equal((await open(next)).result.defaultFrontend, "brief");
  await dev.publish(dream, prior, next, "force");
  const restored = await open(prior);
  assert.equal(restored.epoch, baseline.epoch);
  assert.deepEqual(restored.result, baseline.result);
  const stale = {
    ...context(next),
    epoch: restored.epoch,
    request: randomUUID(),
    name: "points.claim",
    version: original.version,
    source: "brief",
    input: {},
  };
  assert.equal((await travel("callFunction", stale, 409)).error, "UPDATE_REQUIRED");
  const listing = (await travel("catalog", {})).filter((e) => e.id === dream);
  assert.equal(listing.length, 1);
  assert.equal(listing[0].digest, prior);
  // A signed module change requires fresh approval only for the module.
  const changed = structuredClone(compact);
  const device = changed.layers.notebook;
  const bytes = Buffer.concat([
    Buffer.from(device.body, "base64url"),
    Buffer.from([0, 2, 1, 120]), // valid Wasm custom section named x
  ]);
  device.body = bytes.toString("base64url");
  device.sha256 = createHash("sha256").update(bytes).digest("hex");
  const changedId = await revision(changed);
  await dev.publish(dream, changedId, prior, "force");
  await accept(travel, dream, changedId, original.version);
  assert.deepEqual(await permissions(), ["localState", "open"]);
  assert.equal((await travel("open", context(changedId), 403)).error, "CONSENT_REQUIRED");
  const request = { dream, digest: changedId, allow: ["localCompute", "localState"] };
  await travel("allowProgram", { ...request, review: ["localState"] }, 409);
  const details = async () => (await travel("permissions", {dream, detail:true})).sort();
  assert.deepEqual(await details(), ["localState","open","reviewModule:notebook"]);
  await travel("allowProgram",{...request,review:["localCompute"],reviewModules:["other"]},409);
  await travel("allowProgram", { ...request, review: ["localCompute"],reviewModules:["notebook"] });
  await open(changedId);
  // Adding a second local module must not revoke the unchanged one. Its
  // pending name is part of the review so an old dialog cannot approve it.
  const extended=structuredClone(changed);
  extended.layers.second=structuredClone(original.layers.notebook);
  delete extended.layers.second.intents;
  for (const page of ["main","brief"]) extended.layers[page].requires.second=1;
  // An implicit device ledger can only belong to a single local module.
  await revision(extended, "invalid");
  delete extended.requirements.localState;
  const more=await revision(extended);
  await dev.publish(dream,more,changedId,"force");
  await accept(travel, dream, more, original.version);
  assert.deepEqual(await permissions(),["localState","open"]);
  assert.deepEqual(await details(),["localCompute:notebook","localState","open","reviewModule:second"]);
  const partial={...request,digest:more,review:["localCompute"]};
  await travel("allowProgram",partial,409);
  await travel("allowProgram",{...partial,reviewModules:["notebook"]},409);
  await travel("allowProgram",{...partial,reviewModules:["second"]});
  await open(more);
  await dev.publish(dream,changedId,more,"force");
  // Removing the implicit ledger cleared its old grant. Reintroducing it
  // on rollback must not resurrect the prior local storage decision.
  assert.deepEqual(await permissions(), ["localCompute", "open"]);
  assert.equal((await travel("open", context(changedId), 403)).error, "CONSENT_REQUIRED");
  await travel("allowProgram", { ...request, review: ["localState"] });
  assert.deepEqual(await permissions(), ["localCompute", "localState", "open"]);
  await open(changedId);
  await travel("revoke", { dream, cap: "open" });
  await dev.publish(dream, prior, changedId, "force");
  assert.deepEqual(await permissions(), []);
  await travel("allowProgram", { ...request, digest: prior, review: request.allow }, 409);
  await travel("open", context(prior), 403);
  console.log("S2.4 frontend only, changed device, stale review, revocation before rollback OK");
  await dev.withdraw(dream, prior);
  console.log(
    "V30 real signatures: four tampered layers and incompatible frontend refused, same UUID and graph restored, displaced write rejected",
    prior,
    next,
  );
}
