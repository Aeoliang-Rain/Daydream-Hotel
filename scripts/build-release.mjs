import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  createReadStream,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { components, identityFiles, verifyArchive, verifyBases } from "./image-plugins.mjs";
import { checkNotices } from "./production.mjs";
assert(
  !existsSync("miniapps") || !readdirSync("miniapps").length,
  "Release requires an empty plugin catalog",
);
for (const dir of ["apps/api/dist", "packages/contracts/dist", "apps/web/dist"])
  rmSync(dir, { recursive: true, force: true });
const output = "dist-release";
const stage = join(output, `.tmp-${process.pid}`);
const tag = process.env.IMAGE_TAG ?? "1.2.0";
assert(/^[\w][\w.-]{0,127}$/.test(tag));
const platform = process.env.RELEASE_PLATFORM ?? "linux/amd64";
assert.equal(platform, "linux/amd64", "Release requires a pinned platform");
const local = process.env.RELEASE_IMAGE_DIR;
function run(bin, args, env = process.env) {
  execFileSync(bin, args, { stdio: "inherit", env });
}
const mb = process.env.MAX_UPLOAD_SIZE_MB ?? "15";
assert(/^(?:[1-9]|1\d|2[0-5])$/.test(mb));
const env = {
  ...process.env,
  TURBO_FORCE: "true",
  VITE_ENABLE_PWA: process.env.VITE_ENABLE_PWA ?? "false",
  VITE_MAX_UPLOAD_SIZE_MB: mb,
  VITE_APP_NAME: process.env.APP_NAME ?? "Daydream Hotel",
};
const pins = JSON.parse(readFileSync("deploy/images.lock.json"));
const targets = components(tag, pins);
function repository(name) {
  const repo = pins[name].repository ?? `docker.io/library/${name}`;
  assert(/^[a-z0-9][a-z0-9./_-]+$/.test(repo));
  return repo;
}
function evidence() {
  if (local !== undefined) {
    assert(local.length);
    return verifyBases(local, platform);
  }
  const tmp = mkdtempSync(join(tmpdir(), "base-images-"));
  try {
    for (const name of Object.keys(pins)) {
      const ref = `docker://${repository(name)}@${pins[name].manifestDigest}`;
      run("skopeo", [
        "--override-os",
        "linux",
        "--override-arch",
        "amd64",
        "copy",
        "--preserve-digests",
        ref,
        `dir:${join(tmp, `${name}-dir`)}`,
      ]);
      if (pins[name].indexDigest) {
        const indexRef = `docker://${repository(name)}@${pins[name].indexDigest}`;
        writeFileSync(
          join(tmp, `${name}-dir`, "index.json"),
          execFileSync("skopeo", ["inspect", "--raw", indexRef]),
        );
      }
    }
    return verifyBases(tmp, platform);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}
const bases = evidence();
checkNotices(".", false);
const pnpm = process.env.npm_execpath ?? "pnpm";
if (/\.[cm]?js$/i.test(pnpm)) run(process.execPath, [pnpm, "build"], env);
else run(pnpm, ["build"], env);
run(process.execPath, ["scripts/check-web.mjs"], env);
assert(existsSync("apps/api/dist/db/migrations/meta/_journal.json"));
async function sha(file) {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(file)) hash.update(chunk);
  return hash.digest("hex");
}
mkdirSync(stage, { recursive: true });
try {
  for (const f of [
    "LICENSE",
    "THIRD-PARTY-NOTICES.txt",
    "deploy/images.lock.json",
    ".env.example",
    "docker-compose.yml",
    "deploy/nginx/daydream-gateway.conf.template",
    "scripts/render-nginx-conf.mjs",
    "scripts/preflight.mjs",
    "docs/deployment.md",
  ])
    cpSync(f, join(stage, f));
  cpSync("deploy/rauthy", join(stage, "deploy/rauthy"), { recursive: true });
  writeFileSync(join(stage, "identity-files.json"), JSON.stringify(identityFiles(stage), null, 2));
  cpSync("dist-plugins", join(stage, "plugins-init"), { recursive: true });
  cpSync("apps/web/dist", join(stage, "web-dist"), { recursive: true });
  const ids = [];
  for (const component of targets) {
    const { key, base, file, image, dockerfile } = component;
    const expected = component.files?.();
    if (expected) {
      const manifest = key === "api" ? "application-files.json" : `${key}-files.json`;
      writeFileSync(
        join(stage, manifest),
        `${JSON.stringify(
          [...expected].map(([path, entry]) => ({ path, ...entry })),
          null,
          2,
        )}\n`,
      );
    }
    if (!local) {
      if (dockerfile)
        run("docker", ["build", "--platform", platform, "-t", image, "-f", dockerfile, "."]);
      else {
        const pinned = `${repository(base)}@${pins[base].manifestDigest}`;
        run("docker", ["pull", "--platform", platform, pinned]);
        run("docker", ["tag", pinned, image]);
      }
    }
    const path = join(stage, file);
    if (local) cpSync(join(local, file), path);
    else run("docker", ["save", "-o", path, image]);
    const id = verifyArchive(path, image, platform, bases, expected);
    if (!local)
      assert.equal(
        execFileSync("docker", ["image", "inspect", image, "--format", "{{.Id}}"], {
          encoding: "utf8",
        }).trim(),
        id,
      );
    ids.push({ image, platform, id, file });
  }
  writeFileSync(join(stage, "images.json"), JSON.stringify(ids, null, 2));
  const planned = new Set(readdirSync(stage));
  for (const name of readdirSync(output))
    assert(
      name === `.tmp-${process.pid}` || name === "SHA256SUMS.txt" || planned.has(name),
      "Unexpected file in distribution directory",
    );
  const sums = [];
  for (const rel of readdirSync(stage, { recursive: true }).sort()) {
    const file = join(stage, rel);
    if (statSync(file).isFile()) sums.push(`${await sha(file)}  ${rel.replaceAll("\\", "/")}`);
  }
  writeFileSync(join(stage, "SHA256SUMS.txt"), `${sums.join("\n")}\n`);
  // Only replace known build outputs. Never remove a local deployment's .env or data.
  for (const name of readdirSync(stage)) {
    const dest = join(output, name);
    if (existsSync(dest)) rmSync(dest, { recursive: true });
    renameSync(join(stage, name), dest);
  }
  for (const line of readFileSync(join(output, "SHA256SUMS.txt"), "utf8").trimEnd().split("\n")) {
    assert.equal(await sha(join(output, line.slice(66))), line.slice(0, 64));
  }
  console.log(ids, `Verified ${sums.length} files`);
} finally {
  rmSync(stage, { recursive: true, force: true });
}
