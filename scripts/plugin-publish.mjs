import assert from "node:assert/strict";
import { createHash, createPublicKey, sign, verify } from "node:crypto";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmdirSync,
  writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";
import {
  describePlugin,
  registryDigest,
  verifyRegistry,
} from "../packages/contracts/dist/index.js";
const hash = (b) => createHash("sha256").update(b).digest("hex");
const file = (p, n = 262144) => {
  const s = lstatSync(p);
  assert(s.isFile() && !s.isSymbolicLink() && s.size <= n);
  return readFileSync(p);
};
const dir = (p) => {
  mkdirSync(p, { recursive: true });
  assert(lstatSync(p).isDirectory());
};
const present = (p) => !!lstatSync(p, { throwIfNoEntry: false });
const parts = ["manifest.json", "entry.js", "style.css"];
export async function readRelease(root, item) {
  const base = join(root, "releases", item.releaseDir);
  for (const p of [root, join(root, "releases"), base]) assert(lstatSync(p).isDirectory());
  const [manifest, code, css] = parts.map((name, i) =>
    file(join(base, name), [16384, 524288, 262144][i]).toString(),
  );
  assert.deepEqual(await describePlugin(manifest, code, css), item);
  return { item, manifest, code, css };
}
function stage(root, { item, manifest, code, css }) {
  const releases = join(root, "releases");
  const dest = join(releases, item.releaseDir);
  dir(releases);
  if (!present(dest)) {
    const tmp = `${dest}.tmp-${process.pid}`;
    mkdirSync(tmp);
    for (const [i, name] of parts.entries())
      writeFileSync(join(tmp, name), [manifest, code, css][i], { flag: "wx" });
    renameSync(tmp, dest);
  }
  return readRelease(root, item);
}
function replace(path, data) {
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, data, { flag: "wx" });
  renameSync(tmp, path);
}
export async function publish({ root, seed, expected, entries, drop, privateKey, full = false }) {
  root = resolve(root);
  dir(root);
  const lock = join(root, ".publish.lock");
  mkdirSync(lock);
  try {
    const path = join(root, "registry.json");
    const bySlug = new Map();
    let previous;
    if (!full) {
      const source = present(path) ? root : seed;
      assert(source && expected, "首次单盒发布需要种子和预期摘要");
      const base = join(source, "registry.json");
      previous = file(base);
      assert.equal(hash(previous), expected);
      if (privateKey) {
        const pub = createPublicKey(privateKey);
        assert(
          pub.asymmetricKeyType === "ed25519" &&
            file(`${base}.sig`)
              .toString()
              .trim()
              .split(/\s+/)
              .some((s) => verify(null, previous, pub, Buffer.from(s, "base64"))),
        );
      }
      const current = await verifyRegistry(JSON.parse(previous));
      for (const item of current.plugins) {
        await stage(root, await readRelease(source, item));
        bySlug.set(item.slug, item);
      }
    }
    if (drop) assert(bySlug.delete(drop));
    for (const e of entries) {
      await stage(root, e);
      bySlug.set(e.item.slug, e.item);
    }
    const plugins = [...bySlug.values()].sort((a, b) => a.slug.localeCompare(b.slug, "en"));
    const base = {
      apiVersion: 1,
      generatedAt: full ? new Date(0).toISOString() : new Date().toISOString(),
      plugins,
    };
    const registry = await verifyRegistry({
      ...base,
      registryContentSha256: await registryDigest(base),
    });
    const raw = Buffer.from(JSON.stringify(registry));
    assert(raw.length <= 262144);
    if (privateKey) {
      assert.equal(createPublicKey(privateKey).asymmetricKeyType, "ed25519");
      replace(
        `${path}.sig`,
        [previous, raw]
          .filter(Boolean)
          .map((v) => sign(null, v, privateKey).toString("base64"))
          .join("\n"),
      );
    } else assert(!existsSync(`${path}.sig`));
    replace(path, raw);
    return hash(raw);
  } finally {
    rmdirSync(lock);
  }
}
