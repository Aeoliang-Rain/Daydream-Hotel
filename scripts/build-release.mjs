import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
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

// This archived tool builds the 1.x compatibility fixture only. Refuse the
// historical default before creating output or cleaning any build directories.
if (process.argv.length !== 3 || process.argv[2] !== "--compatibility-only") {
  console.error(
    "Legacy packaging is disabled. For current platform candidates see platform/README.md.",
  );
  process.exit(1);
}
assert(
  !existsSync("miniapps") || !readdirSync("miniapps").length,
  "Release requires an empty plugin catalog",
);
for (const dir of [
  "apps/api/dist",
  "packages/contracts/dist",
  "packages/sdk/dist",
  "packages/ui/dist",
  "apps/web/dist",
])
  rmSync(dir, { recursive: true, force: true });
const output = "dist-legacy-compatibility";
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
function offlineBuild(path, file, image, expected) {
  const component = file.slice(0, -4);
  const base = ["api", "signer", "builder"].includes(component) ? "node" : component;
  const temp = mkdtempSync(join(tmpdir(), "image-build-"));
  try {
    let spec = null;
    if (component === "api" || component === "signer" || component === "builder") {
      const api = component === "api";
      const builder = component === "builder";
      if (api || builder) {
        if (api) {
          for (const name of [
            "package.json",
            "apps/api/package.json",
            "packages/contracts/package.json",
            "pnpm-workspace.yaml",
            "pnpm-lock.yaml",
          ])
            cpSync(name, join(temp, name));
        } else {
          for (const name of [
            "package.json",
            "pnpm-workspace.yaml",
            "pnpm-lock.yaml",
            "packages/contracts/package.json",
            "packages/sdk/package.json",
            "packages/ui/package.json",
            "apps/web/package.json",
          ])
            cpSync(name, join(temp, name));
        }
        const command = [
          "install",
          "--offline",
          ...(api ? ["--prod"] : []),
          "--frozen-lockfile",
          "--ignore-scripts",
          "--config.package-import-method=copy",
        ];
        const js = /\.[cm]?js$/.test(pnpm);
        execFileSync(js ? process.execPath : pnpm, js ? [pnpm, ...command] : command, {
          cwd: temp,
          stdio: "inherit",
        });
        checkNotices(temp, api);
      }
      let runtime;
      if (api) {
        runtime = {
          User: "node",
          WorkingDir: "/app",
          Cmd: ["node", "apps/api/dist/index.js"],
          ExposedPorts: { "3000/tcp": {} },
          Env: [
            ...bases.node.config.config.Env,
            "NODE_ENV=production",
            "DEPLOYMENT_RUNTIME=docker",
            "BUILTIN_PLUGIN_DIR=/app/plugins-builtin",
            "PLUGIN_DIR=/data/plugins",
          ],
          Healthcheck: {
            Test: [
              "CMD",
              "node",
              "-e",
              "fetch('http://127.0.0.1:3000/api/v1/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))",
            ],
            Interval: 15000000000,
            Timeout: 4000000000,
            StartPeriod: 30000000000,
          },
        };
      } else if (builder) {
        runtime = {
          User: "65534:65534",
          WorkingDir: "/src",
          Entrypoint: ["node", "/opt/daydream-builder/deploy/forgejo/compile-miniapp.mjs"],
          Cmd: [],
          Env: [
            ...bases.node.config.config.Env,
            "NODE_ENV=production",
            "DAYDREAM_BUILDER_ROOT=/opt/daydream-builder",
          ],
        };
      } else {
        runtime = { User: "node", Entrypoint: ["node", "/sign.mjs"], Cmd: [] };
      }
      let files;
      if (api || builder) {
        files = [...expected].map(([p, entry]) => ({ path: p, ...entry }));
      } else {
        files = [
          {
            path: "sign.mjs",
            type: "file",
            sha256: createHash("sha256")
              .update(readFileSync("deploy/forgejo/sign.mjs"))
              .digest("hex"),
          },
        ];
      }
      spec = { runtime, files, deps: temp };
      if (builder) {
        spec.prefix = "opt/daydream-builder/";
      }
    }
    execFileSync(
      "python3",
      ["deploy/forgejo/assemble.py", base, join(local, `${base}-dir`), path, image],
      { input: JSON.stringify(spec), stdio: ["pipe", "inherit", "inherit"] },
    );
  } finally {
    rmSync(temp, { recursive: true, force: true });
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
    "deploy/nginx/daydream-gateway.conf.template",
    "scripts/render-nginx-conf.mjs",
    "scripts/preflight.mjs",
    "docs/deployment.md",
  ])
    cpSync(f, join(stage, f));
  cpSync("docker-compose.legacy.yml", join(stage, "docker-compose.yml"));
  cpSync("deploy/rauthy", join(stage, "deploy/rauthy"), { recursive: true });
  writeFileSync(join(stage, "identity-files.json"), JSON.stringify(identityFiles(stage), null, 2));
  cpSync("dist-plugins", join(stage, "plugins-init"), { recursive: true });
  cpSync("apps/web/dist", join(stage, "web-dist"), { recursive: true });
  cpSync("deploy/forgejo", join(stage, "deploy/forgejo"), { recursive: true });
  for (const name of ["submit", "pre-receive"])
    chmodSync(join(stage, "deploy/forgejo", name), 0o755);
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
        run("docker", [
          "build",
          "--platform",
          platform,
          "-t",
          image,
          "-f",
          dockerfile,
          key === "signer" ? "deploy/forgejo" : ".",
        ]);
      else {
        const pinned = `${repository(base)}@${pins[base].manifestDigest}`;
        run("docker", ["pull", "--platform", platform, pinned]);
        run("docker", ["tag", pinned, image]);
      }
    }
    const path = join(stage, file);
    if (local) offlineBuild(path, file, image, expected);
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
