import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { lstatSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join, posix } from "node:path";
import { pathToFileURL } from "node:url";
import { gunzipSync } from "node:zlib";
import { expectedBuilderFiles, expectedFiles } from "./production.mjs";

const hash = (b) => createHash("sha256").update(b).digest("hex");
const digest = (b) => `sha256:${hash(b)}`;
const field = (buf, a, n) => buf.toString("utf8", a, a + n).split("\0")[0];
const oci = "application/vnd.oci.image.";
const target = "linux/amd64";
// The verifier and password ingress run from read-only bind mounts. Compare
// every byte to the same Git tree used for the corresponding source archive.
export function identityFiles(root) {
  const tree = JSON.parse(readFileSync("apps/api/dist/source.json")).rootTreeOid;
  assert.match(tree, /^[0-9a-f]{64}$/);
  assert.equal(execFileSync("git", ["write-tree"], { encoding: "utf8" }).trim(), tree);
  const folder = "deploy/rauthy";
  const paths = execFileSync("git", ["ls-tree", "--name-only", "-r", tree, "--", folder], {
    encoding: "utf8",
  })
    .trimEnd()
    .split("\n");
  for (const asset of [
    "verifier.mjs",
    "init-verifier.sql",
    "init.sh",
    "bootstrap.mjs",
    "config.toml",
    "password-guard.mjs",
    "public-url.mjs",
  ])
    assert(paths.includes(`${folder}/${asset}`));
  const files = {};
  for (const dir of new Set([".", root])) {
    assert(
      lstatSync(join(dir, "deploy")).isDirectory() && lstatSync(join(dir, folder)).isDirectory(),
    );
    assert.deepEqual(
      readdirSync(join(dir, folder)).sort(),
      paths.map((p) => p.slice(folder.length + 1)),
    );
    for (const path of paths) {
      const file = join(dir, path);
      assert(lstatSync(file).isFile(), path);
      const expected = execFileSync("git", ["cat-file", "blob", `${tree}:${path}`]);
      assert.equal(hash(readFileSync(file)), hash(expected), path);
      files[path] = hash(expected);
    }
  }
  return { rootTreeOid: tree, files };
}
function validateConfig(config, platform) {
  assert.equal(platform, target);
  assert.equal(`${config.os}/${config.architecture}`, platform);
  assert.equal(config.rootfs.type, "layers");
  assert(Array.isArray(config.rootfs.diff_ids));
}
export function components(tag, pins) {
  const targets = [
    {
      key: "api",
      base: "node",
      image: `daydream-hotel-api:${tag}`,
      file: "api.tar",
      dockerfile: "docker/Dockerfile.api",
      files: expectedFiles,
      checkRuntime,
    },
    {
      key: "signer",
      base: "node",
      file: "signer.tar",
      image: `daydream-hotel-signer:${tag}`,
      dockerfile: "deploy/forgejo/Dockerfile.signer",
      files: () =>
        new Map([
          ["sign.mjs", { type: "file", sha256: hash(readFileSync("deploy/forgejo/sign.mjs")) }],
        ]),
      checkRuntime(config, base) {
        assert.equal(config.User, "node");
        assert.deepEqual(config.Entrypoint, ["node", "/sign.mjs"]);
        assert.equal(config.Cmd?.length ?? 0, 0);
        assert.deepEqual(config.Env, base.Env);
        assert(!config.Healthcheck);
        assert.deepEqual(config.Volumes ?? {}, {});
        assert.equal(config.WorkingDir ?? "", base.WorkingDir ?? "");
      },
    },
    {
      key: "builder",
      base: "node",
      file: "builder.tar",
      image: `daydream-hotel-builder:${tag}`,
      dockerfile: "deploy/forgejo/Dockerfile.builder",
      files: expectedBuilderFiles,
      checkRuntime(config, base) {
        assert.equal(config.User, "65534:65534");
        assert.equal(config.WorkingDir, "/src");
        assert.deepEqual(config.Entrypoint, [
          "node",
          "/opt/daydream-builder/deploy/forgejo/compile-miniapp.mjs",
        ]);
        assert.equal(config.Cmd?.length ?? 0, 0);
        assert.deepEqual(config.Env, [
          ...base.Env,
          "NODE_ENV=production",
          "DAYDREAM_BUILDER_ROOT=/opt/daydream-builder",
        ]);
        assert(!config.Healthcheck);
        assert.deepEqual(config.Volumes ?? {}, {});
      },
    },
    { key: "postgres", base: "postgres", image: "postgres:17-alpine", file: "postgres.tar" },
  ];
  for (const [key, pin] of Object.entries(pins)) {
    assert(/^[a-z][a-z0-9-]*$/.test(key));
    if (pin.image) {
      assert(!targets.some((item) => item.key === key));
      assert(/^[a-z0-9][a-z0-9./:_-]*:[\w.-]+$/.test(pin.image));
      targets.push({ key, base: key, image: pin.image, file: `${key}.tar` });
    }
  }
  assert.equal(new Set(targets.map((t) => t.image)).size, targets.length);
  for (const item of targets) assert(Object.hasOwn(pins, item.base));
  return targets;
}
export function verifyBases(dir, platform) {
  const lock = JSON.parse(readFileSync("deploy/images.lock.json"));
  const bases = {};
  components("check", lock);
  for (const name of Object.keys(lock)) {
    const pin = lock[name];
    assert.equal(pin.platform, platform);
    const root = join(dir, `${name}-dir`);
    const check = (label, raw, expected) => {
      const actual = digest(raw);
      console.log(name, label, "actual", actual, "expected", expected);
      assert.equal(actual, expected, `${name} ${label} digest ${actual} != ${expected}`);
    };
    const manifestBytes = readFileSync(join(root, "manifest.json"));
    check("manifest", manifestBytes, pin.manifestDigest);
    if (pin.indexDigest !== undefined) {
      const raw = readFileSync(join(root, "index.json"));
      check("index", raw, pin.indexDigest);
      const index = JSON.parse(raw);
      assert.equal(index.schemaVersion, 2);
      assert.equal(index.mediaType, `${oci}index.v1+json`);
      const candidates = index.manifests.filter(
        (x) => `${x.platform?.os}/${x.platform?.architecture}` === platform,
      );
      assert.equal(candidates.length, 1);
      assert.equal(candidates[0].digest, pin.manifestDigest);
      assert.equal(candidates[0].size, manifestBytes.length);
      assert.equal(candidates[0].mediaType, `${oci}manifest.v1+json`);
    }
    const m = JSON.parse(manifestBytes);
    assert.equal(m.schemaVersion, 2);
    assert.equal(m.mediaType, `${oci}manifest.v1+json`);
    const blob = (descriptor, mediaType) => {
      assert.equal(descriptor.mediaType, oci + mediaType);
      assert(/^sha256:[0-9a-f]{64}$/.test(descriptor.digest));
      const b = readFileSync(join(root, descriptor.digest.slice(7)));
      assert.equal(b.length, descriptor.size);
      return b;
    };
    const bytes = blob(m.config, "config.v1+json");
    check("config", bytes, pin.configDigest);
    assert.equal(digest(bytes), m.config.digest);
    const config = JSON.parse(bytes);
    validateConfig(config, platform);
    const ids = config.rootfs.diff_ids;
    assert.deepEqual(ids, pin.diffIds);
    assert.equal(ids.length, m.layers.length);
    assert.deepEqual(
      m.layers.map((l) => l.digest),
      pin.compressedLayers,
    );
    for (const [i, layer] of m.layers.entries()) {
      const packed = blob(layer, "layer.v1.tar+gzip");
      check(`blob ${i}`, packed, pin.compressedLayers[i]);
      check(`diff_id ${i}`, gunzipSync(packed), ids[i]);
    }
    bases[name] = { config, configDigest: digest(bytes) };
  }
  const compose = readFileSync("docker-compose.legacy.yml", "utf8");
  const verifier = compose.split("  rauthy-revocation-verifier:\n").at(1)?.split("\nnetworks:")[0];
  assert(
    verifier?.includes("image: daydream-hotel-api:") &&
      verifier.includes("user: node") &&
      verifier.includes("networks: [auth]") &&
      !verifier.includes("ports:") &&
      verifier.includes("/app/apps/api/verifier.mjs"),
  );
  return bases;
}

// Honor GNU long paths and long link targets as well as byte-counted PAX
// records. Reject metadata that can change extraction semantics.
function walk(buf, visit) {
  let path;
  let link;
  for (let i = 0; i + 512 <= buf.length; ) {
    const h = buf.subarray(i, i + 512);
    if (!h[0] && h.every((b) => !b)) {
      assert(path === undefined && link === undefined && buf.subarray(i).every((b) => !b));
      return;
    }
    const sum = h.reduce((v, b, k) => v + (k >= 148 && k < 156 ? 32 : b), 0);
    assert.equal(Number.parseInt(field(h, 148, 8), 8), sum);
    const octal = field(h, 124, 12).trim();
    assert(/^[0-7]+$/.test(octal));
    const size = Number.parseInt(octal, 8);
    assert(i + 512 + size <= buf.length);
    const bytes = buf.subarray(i + 512, i + 512 + size);
    i += 512 + Math.ceil(size / 512) * 512;
    const type = field(h, 156, 1) || "0";
    if (type === "L") {
      assert(path === undefined);
      path = field(bytes, 0, size);
      continue;
    }
    if (type === "K") {
      assert(link === undefined);
      link = field(bytes, 0, size);
      continue;
    }
    if (type === "x" || type === "g") {
      for (let pos = 0; pos < size; ) {
        const space = bytes.indexOf(32, pos);
        assert(space > pos);
        const len = Number(bytes.toString("ascii", pos, space));
        const stop = pos + len;
        assert(
          Number.isSafeInteger(len) && stop > space + 2 && stop <= size && bytes[stop - 1] === 10,
        );
        const line = bytes.toString("utf8", space + 1, stop - 1);
        const split = line.indexOf("=");
        assert(split > 0);
        const key = line.slice(0, split);
        const value = line.slice(split + 1);
        if (key === "path") {
          assert(type === "x" && path === undefined);
          path = value;
        } else if (key === "linkpath") {
          assert(type === "x" && link === undefined);
          link = value;
        } else
          assert(["atime", "ctime", "mtime", "uid", "gid", "uname", "gname"].includes(key), key);
        pos = stop;
      }
      continue;
    }
    const prefix = field(h, 257, 6) === "ustar" ? field(h, 345, 155) : "";
    const raw = path ?? (prefix ? `${prefix}/` : "") + field(h, 0, 100);
    const to = link ?? field(h, 157, 100);
    path = link = undefined;
    assert(
      raw &&
        !raw.startsWith("/") &&
        !raw.includes("\\") &&
        !raw.includes("\0") &&
        !raw.split("/").includes(".."),
    );
    visit(posix.normalize(raw).replace(/\/$/, ""), type, bytes, to);
  }
  throw Error("Truncated tar");
}
function checkRuntime(config, base) {
  assert.equal(config.User, "node");
  assert.equal(config.WorkingDir, "/app");
  assert.deepEqual(config.Entrypoint, base.Entrypoint);
  assert.deepEqual(config.Cmd, ["node", "apps/api/dist/index.js"]);
  assert.deepEqual(config.Env, [
    ...base.Env,
    "NODE_ENV=production",
    "DEPLOYMENT_RUNTIME=docker",
    "BUILTIN_PLUGIN_DIR=/app/plugins-builtin",
    "PLUGIN_DIR=/data/plugins",
  ]);
  assert.deepEqual(config.Healthcheck, {
    Test: [
      "CMD",
      "node",
      "-e",
      "fetch('http://127.0.0.1:3000/api/v1/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))",
    ],
    Interval: 15000000000,
    Timeout: 4000000000,
    StartPeriod: 30000000000,
  });
  assert.deepEqual(config.Volumes ?? {}, {});
}
function inspectLayer(data, expected, actual) {
  walk(data, (path, type, bytes, target) => {
    if (path === ".") {
      assert(type === "5" && !bytes.length);
      return;
    }
    assert(!path.split("/").some((s) => s.startsWith(".wh.")), "Application whiteout");
    assert(expected.has(path), `Unregistered path ${path}`);
    assert(!actual.has(path), `Duplicate path ${path}`);
    assert(["0", "5", "2"].includes(type) && (type === "0" || !bytes.length), path);
    const entry =
      type === "0"
        ? { type: "file", sha256: hash(bytes) }
        : type === "5"
          ? { type: "dir" }
          : { type: "symlink", target };
    assert.deepEqual(entry, expected.get(path), `Content or type differs at ${path}`);
    actual.set(path, entry);
  });
}
export function verifyArchive(archive, image, platform, bases, expected) {
  const pin = JSON.parse(readFileSync("deploy/images.lock.json"));
  const spec = components(process.env.IMAGE_TAG ?? "1.2.0", pin).find(
    (item) => item.image === image,
  );
  assert(spec, "Unknown image");
  const verified =
    bases ?? verifyBases(process.env.RELEASE_IMAGE_DIR ?? dirname(archive), platform);
  const base = verified[spec.base];
  const entries = spec.files ? (expected ?? spec.files()) : undefined;
  const prefix = base.config.rootfs.diff_ids;
  const objects = new Map();
  walk(readFileSync(archive), (name, type, data) => {
    if (type === "5") return;
    assert(type === "0" && !objects.has(name));
    objects.set(name, data);
  });
  const take = (path) => {
    assert(objects.has(path), path);
    const data = objects.get(path);
    objects.delete(path);
    return data;
  };
  const manifest = JSON.parse(take("manifest.json"));
  assert.equal(manifest.length, 1);
  const [item] = manifest;
  assert(
    item.RepoTags.length === 1 && [image, `docker.io/library/${image}`].includes(item.RepoTags[0]),
  );
  const raw = take(item.Config);
  const id = hash(raw);
  assert([`${id}.json`, `blobs/sha256/${id}`].includes(item.Config));
  const config = JSON.parse(raw);
  validateConfig(config, platform);
  const ids = config.rootfs.diff_ids;
  assert.equal(ids.length, item.Layers.length);
  assert.deepEqual(ids.slice(0, prefix.length), prefix);
  if (spec.checkRuntime) spec.checkRuntime(config.config, base.config.config);
  else {
    assert.equal(ids.length, prefix.length);
    assert.equal(digest(raw), base.configDigest);
  }
  const actual = new Map();
  for (const [i, path] of item.Layers.entries()) {
    const packed = take(path);
    if (path.startsWith("blobs/")) assert.equal(path, `blobs/sha256/${hash(packed)}`);
    const data = packed[0] === 31 && packed[1] === 139 ? gunzipSync(packed) : packed;
    const observed = digest(data);
    assert.equal(observed, ids[i]);
    console.log("Archive layer", image, i, observed);
    if (i < prefix.length) {
      assert.equal(observed, prefix[i]);
      if (!["rauthy", "forgejo"].includes(spec.base))
        walk(data, (key) => {
          assert(key !== "app" && !key.startsWith("app/"), "Unexpected base build output");
          if (spec.key === "builder") {
            assert(
              key !== "opt/daydream-builder" && !key.startsWith("opt/daydream-builder/"),
              "Unexpected base build output",
            );
          }
        });
    } else {
      inspectLayer(data, entries, actual);
      console.log("Application layer", i, "actual", observed, "expected", ids[i]);
    }
  }
  for (const [path, bytes] of objects) {
    assert(
      ["index.json", "oci-layout", "repositories"].includes(path) ||
        path === `blobs/sha256/${hash(bytes)}`,
    );
    assert(bytes.length < 1024 * 1024);
    JSON.parse(bytes);
  }
  if (entries) {
    for (const key of entries.keys()) assert(actual.has(key), `Missing path ${key}`);
    assert.deepEqual(actual, entries);
  }
  console.log("Verified", image, "layers", ids.length, "application entries", actual.size);
  return digest(raw);
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const path = process.argv[2];
    if (path === "--verify-identity") {
      const root = process.argv[3] ?? "dist-release";
      assert.deepEqual(
        identityFiles(root),
        JSON.parse(readFileSync(join(root, "identity-files.json"))),
      );
      console.log("Verified identity mounts and source tree");
      process.exit(0);
    }
    const platform = process.env.RELEASE_PLATFORM ?? target;
    const bases = verifyBases(process.env.RELEASE_IMAGE_DIR ?? dirname(path), platform);
    const key = process.argv[3] ?? "api";
    const item = components(
      process.env.IMAGE_TAG ?? "1.2.0",
      JSON.parse(readFileSync("deploy/images.lock.json")),
    ).find((t) => t.key === key);
    assert(item, "Unknown component");
    verifyArchive(path, item.image, platform, bases);
  } catch (e) {
    console.error(e.message);
    process.exitCode = 1;
  }
}
