// Exercise the same queue, isolated compiler, restricted signer, publication
// and traveler open path as the products. Only the read-only origin is a fixture.
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { verifyProject } from "./sdk/bin/daydream.mjs";
import { sdkVersion, verifyLibrary, verifyProgram } from "./sdk/dist/index.js";

function capabilities(pkg) {
  const allow = [];
  if (Object.values(pkg.layers).some((l) => l.role === "local")) allow.push("localCompute");
  if (pkg.actions.some((a) => a.permission === "media.control")) allow.push("mediaPlayback");
  if (
    pkg.requirements.localState ||
    pkg.resources.some((r) => r.location === "local" && r.access === "owner")
  )
    allow.push("localState");
  if (
    pkg.resources.some(
      (r) =>
        r.access === "owner" &&
        (r.schema || (r.encrypted && r.kind === "database" && r.location === "cloud")),
    )
  )
    allow.push("read", "write");
  if (pkg.requirements.required.includes("content.read") && !allow.includes("read"))
    allow.push("read");
  return allow;
}

export async function verifyExamples({ db, create, queue, publish, traveler, serve, until }) {
  const dir = new URL("./examples/", import.meta.url);
  const names = readdirSync(dir, { withFileTypes: true })
    .filter((d) => d.isDirectory() && existsSync(new URL(`${d.name}/dream.json`, dir)))
    .map((d) => d.name)
    .sort();
  assert(names.length >= 19);
  let revision = 800;
  for (const name of names) {
    const source = new URL(`${name}/`, dir);
    const raw = readFileSync(new URL("dream.json", source));
    const pkg = JSON.parse(raw);
    const library = pkg.format === "daydream.library/1";
    const digest = library
      ? JSON.parse(readFileSync(new URL("protocol4.fixture.json", source))).digest
      : verifyProject(fileURLToPath(source)).packageManifestDigest;
    const dream = await create(name);
    serve(++revision, raw);
    const job = await queue(dream, revision);
    const row = await until(async () => {
      const { rows } = await db.query("SELECT status,digest FROM build_job WHERE id=$1", [job]);
      return rows[0] && !["queued", "building"].includes(rows[0].status) && rows[0];
    }, 60000);
    assert.equal(row.status, "verified", `${name} build ${row.status}`);
    assert.equal(row.digest, digest, `${name} pinned manifest`);
    const signed = await db.query(
      "SELECT octet_length(signature) AS bytes FROM edition WHERE dream_id=$1 AND digest=$2",
      [dream, digest],
    );
    assert.equal(signed.rows[0]?.bytes, 64, `${name} signature`);
    await publish({ dream, digest, policy: "compatible" });
    if (library) await traveler("grant", { dream, cap: "open" });
    else await traveler("allowProgram", { dream, digest, allow: capabilities(pkg) });
    const { result } = await traveler("open", {
      dream,
      digest,
      version: pkg.version,
      sdk: pkg.sdk,
      protocolVersion: pkg.sdk,
      manifestVersion: 1,
      hostSdkVersion: sdkVersion,
    });
    if (library) await verifyLibrary(result, digest, [5, 4]);
    else await verifyProgram(result, digest);
    console.log("EXAMPLE_OK", name, pkg.sdk, digest);
  }
  console.log("Verified, published and opened", names.length, "committed examples");
}
