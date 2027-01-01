// Same packaging and signing boundary as the release builder. Only test keys
// supplied by an isolated instance can register a candidate here.
import { createHash, sign } from "node:crypto";
import assert from "node:assert/strict";
import { verifyProgram } from "../sdk/dist/program.js";
import { businessLayer, notebookRoutes } from "./business.mjs";

const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const canonical = (value) => {
  if (Array.isArray(value)) return value.map(canonical);
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(Object.keys(value).sort().map((key) => [key, canonical(value[key])]));
};

export function currentProgram({
  version = "1.0.0",
  title = "手记",
  resources = [{
    id: "notebook", label: "笔记", kind: "database", location: "cloud",
    access: "owner", classification: "ordinary", encrypted: false,
    schema: { version: 1, kv: true },
  }],
  routes = notebookRoutes(),
} = {}) {
  const body = Buffer.from(
    "var Dream={render:()=>({title:" + JSON.stringify(title) +
    ",blocks:[{type:'text',text:'一页手记'}]})};",
  );
  const pkg = {
    format: "daydream.dream/1", sdk: 5, protocolVersion: 5,
    manifestVersion: 1, sdkVersion: "0.7.0", version, defaultFrontend: "main",
    requirements: {
      devices: ["desktop", "phone", "tablet"], inputAny: ["touch", "pointer", "pen"],
      memoryMiB: 8, minHeight: 240, minWidth: 240, optional: [],
      orientation: ["portrait", "landscape"], platforms: ["windows", "android", "web"],
      preferredHeight: 600, preferredWidth: 720, required: [],
      windows: ["fullscreen", "split", "window"],
    },
    resources, actions: [],
    layers: {
      main: {
        role: "frontend", interface: 1, kind: "js", requires: { bridge: 1 }, version,
        body: body.toString("base64url"), sha256: hash(body),
      },
    },
  };
  pkg.layers.bridge = businessLayer(pkg, routes);
  return pkg;
}

export function packageDigest(pkg) {
  const manifest = structuredClone(pkg);
  for (const layer of Object.values(manifest.layers)) {
    assert.equal(hash(Buffer.from(layer.body, "base64url")), layer.sha256);
    delete layer.body;
  }
  return hash(JSON.stringify(canonical(manifest)));
}

export async function stageProgram({ rpc, db, builder, instance }, { dream, source, revision, pkg }) {
  const digest = packageDigest(pkg);
  const delivered = structuredClone(pkg);
  for (const layer of Object.values(delivered.layers)) {
    if (layer.role === "cloud") delete layer.body;
  }
  await verifyProgram(delivered, digest);
  const signature = sign(
    null,
    Buffer.from(["ddh-program-v1", instance, dream, revision, source, digest].join("\n")),
    builder.privateKey,
  );
  await rpc("queue", { dream, revision }, "studio");
  await db.query(
    "INSERT INTO edition(dream_id,digest,version,revision,sdk,manifest,signature) VALUES($1,$2,$3,$4,5,$5,$6)",
    [dream, digest, pkg.version, revision, pkg, signature],
  );
  const job = await db.query(
    "UPDATE build_job SET status='verified',digest=$1 WHERE dream_id=$2 AND revision=$3",
    [digest, dream, revision],
  );
  assert.equal(job.rowCount, 1);
  const snapshot = await db.query(
    "SELECT 1 FROM build_source s JOIN build_job j ON s.job=j.id WHERE j.dream_id=$1 AND j.revision=$2 AND s.hash=encode(sha256(s.content),'hex')",
    [dream, revision],
  );
  assert.equal(snapshot.rowCount, 1, "sourceFixture must retain each signed build input");
  return {
    dream, version: pkg.version, digest, sdk: pkg.sdk,
    source: pkg.defaultFrontend, protocolVersion: pkg.protocolVersion,
    manifestVersion: pkg.manifestVersion, hostSdkVersion: "0.7.0",
  };
}

// These helpers address the cloud service on the isolated product channel.
// They never manufacture local module tickets or emulate the guest runtime.
export function notebook(rpc, identity) {
  const send = (operation, status = 200, subject = "alice", product = "traveler") =>
    rpc("records", { ...identity, resource: "notebook", operation }, product, status, subject);
  return {
    admit: (subject = "alice") => rpc(
      "allowProgram",
      { dream: identity.dream, digest: identity.digest, allow: ["localCompute", "read", "write"] },
      "traveler", 200, subject,
    ),
    read: (key, ...args) => send({ kind: "kvGet", key }, ...args),
    set: ({key, value, request, revision}, ...args) =>
      send({ kind: "commit", request, actions: [{ kind: "kvSet", key, value, revision }] }, ...args),
    remove: ({key, request, revision}, ...args) =>
      send({ kind: "commit", request, actions: [{ kind: "kvDelete", key, revision }] }, ...args),
  };
}
