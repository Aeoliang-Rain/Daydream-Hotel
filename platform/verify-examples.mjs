// Exercise the same queue, isolated compiler, restricted signer, publication
// and traveler open path as the products. Only the read-only origin is a fixture.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, realpathSync, statSync } from "node:fs";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { verifyProject } from "./sdk/bin/daydream.mjs";
import { sdkVersion, verifyProgram } from "./sdk/dist/index.js";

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

const required = [
  "bulletin",
  "capture",
  "clipboard",
  "compass",
  "conductor",
  "courier",
  "keepsake",
  "location",
  "manual",
  "notes",
  "points",
  "pulse",
  "radio",
  "relay",
  "reminder",
  "report",
  "satchel",
  "tandem",
  "weather",
];
function collection(dir, names, group) {
  const entries = readdirSync(dir, { withFileTypes: true })
    .filter((d) => d.isDirectory() && existsSync(new URL(`${d.name}/dream.json`, dir)))
    .map((d) => d.name)
    .sort();
  for (const name of names) assert(entries.includes(name), `missing ${group} package ${name}`);
  return entries.map((name) => {
    assert.match(name, /^[a-z][a-z0-9-]{0,33}$/);
    return { source: new URL(`${name}/`, dir), group, name };
  });
}
function external(path) {
  assert(isAbsolute(path), "use an absolute path for external acceptance inputs");
  const root = realpathSync(path);
  const rel = relative(fileURLToPath(new URL("../", import.meta.url)), root);
  assert(
    rel.startsWith(`..${sep}`) || isAbsolute(rel),
    "external projects need an independent checkout",
  );
  return pathToFileURL(root + sep);
}
function publicInputs(source) {
  const load = (name) => {
    assert.match(name, /^[a-zA-Z][a-zA-Z0-9._/-]{0,199}$/);
    assert(!name.split("/").some((p) => ["", ".", ".."].includes(p)));
    const file = resolve(fileURLToPath(source), name);
    assert.equal(realpathSync(file), file);
    const stat = statSync(file);
    assert(stat.isFile() && stat.size <= 1048576);
    return readFileSync(file);
  };
  const { sources } = JSON.parse(load("dream.lock.json"));
  assert(sources && Object.keys(sources).length > 0 && Object.keys(sources).length <= 1024);
  load("manifest.json");
  load("dream.json");
  for (const [name, digest] of Object.entries(sources))
    assert.equal(createHash("sha256").update(load(name)).digest("hex"), digest, name);
}

export function* studioPackages(inputs = {}) {
  const candidates = [
    ...collection(new URL("./fixtures/programs/", import.meta.url), required, "protocol"),
    ...collection(
      new URL("./templates/", import.meta.url),
      ["manual", "notes", "points"],
      "starter",
    ),
  ];
  if (inputs.TEST_STUDIO_EXAMPLES)
    candidates.push(...collection(external(inputs.TEST_STUDIO_EXAMPLES), required, "teaching"));
  if (inputs.TEST_STUDIO_APP)
    candidates.push({
      source: external(inputs.TEST_STUDIO_APP),
      group: "application",
      name: "release",
    });
  for (const { name, source, group } of candidates) {
    if (group !== "protocol") publicInputs(source);
    const raw = readFileSync(new URL("dream.json", source));
    const pkg = JSON.parse(raw);
    assert.equal(pkg.protocolVersion, 5);
    const digest = verifyProject(fileURLToPath(source)).packageManifestDigest;
    yield { name, group, raw, pkg, digest };
  }
}

export async function verifyExamples({
  db,
  create,
  queue,
  publish,
  traveler,
  serve,
  until,
  inputs = process.env,
}) {
  let revision = 800;
  let count = 0;
  for (const { name, group, raw, pkg, digest } of studioPackages(inputs)) {
    const dream = await create(group === "protocol" ? name : `${group}-${name}`);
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
    // Only the isolated bulletin fixture requests an extra function scope.
    // The instance's network policy is never liberalized for this test.
    const prior =
      name === "bulletin"
        ? (await db.query("SELECT enabled FROM function_policy")).rows[0].enabled
        : undefined;
    if (prior === false) await db.query("UPDATE function_policy SET enabled=true");
    try {
      await publish({ dream, digest, policy: "compatible" });
    } finally {
      if (prior === false) await db.query("UPDATE function_policy SET enabled=false");
    }
    await traveler("allowProgram", { dream, digest, allow: capabilities(pkg) });
    const { result } = await traveler("open", {
      dream,
      digest,
      version: pkg.version,
      sdk: pkg.sdk,
      protocolVersion: pkg.sdk,
      manifestVersion: 1,
      hostSdkVersion: sdkVersion,
    });
    await verifyProgram(result, digest);
    count++;
    console.log("STUDIO_PACKAGE_OK", group, name, pkg.sdk, digest);
  }
  console.log("Verified, published and opened", count, "isolated Studio packages");
}
