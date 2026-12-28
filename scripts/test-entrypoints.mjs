// Keep the historical integration suite available without publishing its output.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parse } from "yaml";
import { checkWorkflow } from "./check-isolation-gate.mjs";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
const { scripts } = JSON.parse(read("../package.json"));
assert.match(scripts.dev, /--filter @daydream\/web exec vite --config v2\/vite\.config\.mjs$/);
assert.equal(scripts["build:release"], "node scripts/build-release.mjs");
const legacy = read("build-release.mjs");
const guard = legacy.indexOf('process.argv[2] !== "--compatibility-only"');
assert(guard > 0 && guard < legacy.indexOf("rmSync("));
assert(legacy.includes('const output = "dist-legacy-compatibility"'));

for (const file of ["../docker-compose.legacy.yml", "../docker-compose.dev.yml"]) {
  const { services } = parse(read(file));
  assert(services.postgres && services.rauthy);
  for (const [name, service] of Object.entries(services)) {
    assert(Array.isArray(service.profiles) && service.profiles.length > 0, name);
    if (!["forgejo", "dispatcher", "runner", "runner-pr", "signer"].includes(name)) {
      assert.deepEqual(service.profiles, ["legacy-compatibility"], name);
    }
  }
}

const current = parse(read("../compose.yaml"), { merge: true, maxAliasCount: 1000 });
const { services } = current;
assert.deepEqual(services.init.profiles, ["setup"]);
assert.equal(services.init.network_mode, "none");
assert.equal(services.compiler.network_mode, "none");
assert.deepEqual(services.compiler.volumes, ["compile:/compile"]);
assert.deepEqual(services.grants.volumes.slice(0, 1), ["grants:/run/role:ro"]);
assert(
  services.edge.ports.length === 4 && services.edge.ports.every((p) => p.startsWith("127.0.0.1:")),
);
for (const name of [
  "hotel",
  "identity",
  "traveler",
  "studio",
  "admin",
  "builder",
  "compiler",
  "postgres",
  "rauthy",
  "grants",
  "edge",
]) {
  const s = services[name];
  assert(!s.profiles && s.read_only && !s.privileged && !s.build);
  assert(!/^(0|root)(:|$)/.test(s.user));
  assert.deepEqual(s.cap_drop, ["ALL"]);
  if (name !== "edge") assert(!s.ports);
  if (!["edge", "compiler"].includes(name)) assert.equal(s.network_mode, "service:edge");
  if (name !== "builder") assert(!s.volumes.some((v) => v.startsWith("builder:")));
  if (s.image === services.hotel.image) assert.equal(s.pull_policy, "never");
  else assert.match(s.image, /@sha256:[a-f0-9]{64}$/);
}
const optional = parse(read("../platform/compose/forgejo.yaml")).services.forgejo;
assert(!optional.ports && optional.network_mode === "service:edge");
assert.match(optional.image, /@sha256:[a-f0-9]{64}$/);

const desktop = parse(read("../.github/workflows/desktop-ci.yml"), { maxAliasCount: 0 });
checkWorkflow(desktop, "desktop-ci.yml");
const { jobs } = desktop;
const uploads = Object.values(jobs)
  .flatMap((job) => job.steps)
  .filter((step) => step.uses?.startsWith("actions/upload-artifact@"));
const products = new Set();
for (const { with: params } of uploads) {
  const match = /^platform-(windows|android|emulator)-/.exec(params.name);
  assert(match, "unexpected desktop artifact");
  products.add(match[1]);
  assert.equal(params["if-no-files-found"], "error");
  assert(!params.path.includes("apps/desktop/packages"));
}
assert.equal(uploads.length, 3);
assert.deepEqual(products, new Set(["windows", "android", "emulator"]));
console.log(
  "Current Compose deployment, V2 dev, opt-in legacy fixtures and isolated desktop packages OK",
);
