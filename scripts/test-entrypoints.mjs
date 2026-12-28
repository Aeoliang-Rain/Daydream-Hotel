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

for (const file of ["../docker-compose.yml", "../docker-compose.dev.yml"]) {
  const { services } = parse(read(file));
  assert(services.postgres && services.rauthy);
  for (const [name, service] of Object.entries(services)) {
    assert(Array.isArray(service.profiles) && service.profiles.length > 0, name);
    if (!["forgejo", "dispatcher", "runner", "runner-pr", "signer"].includes(name)) {
      assert.deepEqual(service.profiles, ["legacy-compatibility"], name);
    }
  }
}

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
console.log("V2 dev, opt-in legacy fixtures and isolated desktop packages OK");
