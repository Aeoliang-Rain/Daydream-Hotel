import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { parse } from "yaml";

const lock = (file) => parse(readFileSync(file, "utf8"), { maxAliasCount: 0 });
const pinned = lock("pnpm-lock.yaml");
const lines = readFileSync("THIRD-PARTY-NOTICES.txt", "utf8").split("\n");
const start = lines.indexOf("Package and version   SPDX expression   Scope") + 1;
const end = lines.indexOf("End of package inventory");
assert(start > 0 && end > start);
const notices = new Map();
for (const line of lines.slice(start, end)) {
  if (!line) continue;
  const [name, spdx, scope, ...extra] = line.split("   ");
  assert(!notices.has(name) && spdx && !extra.length);
  assert(/^(?:build|web)$/.test(scope));
  notices.set(name, { spdx, scope });
}
assert.deepEqual([...notices.keys()], Object.keys(pinned.packages).sort());

function checkNotices(root) {
  const store = join(root, "node_modules/.pnpm");
  const installed = lock(join(store, "lock.yaml"));
  const names = Object.keys(installed.packages);
  for (const id of names) {
    assert.deepEqual(installed.packages[id].resolution, pinned.packages[id].resolution);
    assert(notices.has(id), id);
  }
  const snapshots = Object.keys(installed.snapshots);
  for (const key of snapshots) assert(notices.has(key.split("(")[0]), key);
  const actual = new Set();
  for (const item of readdirSync(store, { withFileTypes: true })) {
    if (!item.isDirectory() || item.name === "node_modules") continue;
    const dir = join(store, item.name, "node_modules");
    function visit(parent, scope = "") {
      for (const entry of readdirSync(parent, { withFileTypes: true })) {
        if (!entry.isDirectory() || entry.name === ".bin") continue;
        const path = join(parent, entry.name);
        if (!scope && entry.name.startsWith("@")) {
          visit(path, `${entry.name}/`);
          continue;
        }
        const pkg = JSON.parse(readFileSync(join(path, "package.json")));
        const id = `${pkg.name}@${pkg.version}`;
        assert.equal(scope + entry.name, pkg.name);
        assert(Object.hasOwn(installed.packages, id), id);
        const license = pkg.license;
        assert.equal(notices.get(id)?.spdx, license, id);
        actual.add(id);
      }
    }
    visit(dir);
  }
  assert(actual.size > 0);
  console.log(
    "Confirmed license inventory for",
    notices.size,
    "locked packages and",
    actual.size,
    "installed variants.",
  );
}
checkNotices(".");
