import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
} from "node:fs";
import { request as httpRequest } from "node:http";
import { request } from "node:https";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { ForgeBuildContextSchema, parseWireJson } from "../../packages/contracts/dist/index.js";
import { fetchLockedTarballs } from "./npm-fetch.mjs";
import { freezeCore } from "./verify-worker.mjs";
export { lowerComponent } from "./wasi-compile.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const verifyWorkerPath = fileURLToPath(new URL("./verify-worker.mjs", import.meta.url));
const lock = JSON.parse(readFileSync(join(root, "deploy/images.lock.json")));
const digest = (b) => createHash("sha256").update(b).digest("hex");
const MAX_OIDC_TOKEN_BYTES = 16384;
const WORKER_MAX_OUTPUT_BYTES = 16 * 1024 * 1024;

export function verifyWorkerEnv(sourceEnv = process.env) {
  const clean = {
    NODE_ENV: "production",
    PATH: sourceEnv.PATH ?? "",
  };
  if (process.platform === "win32") {
    for (const key of ["SystemRoot", "TEMP", "TMP"]) {
      if (sourceEnv[key]) clean[key] = sourceEnv[key];
    }
  } else if (sourceEnv.TMPDIR) {
    clean.TMPDIR = sourceEnv.TMPDIR;
  }
  return clean;
}

export function runVerifyWorker(op, payload, options = {}) {
  const timeoutMs = options.timeoutMs ?? (op === "freeze" ? 60000 : 30000);
  const maxHeapMb = options.maxHeapMb ?? 256;
  const scriptPath = options.workerPath ?? verifyWorkerPath;
  const workerEnv = verifyWorkerEnv(options.env ?? process.env);
  return new Promise((resolvePromise, reject) => {
    const child = spawn(process.execPath, [`--max-old-space-size=${maxHeapMb}`, scriptPath, op], {
      env: workerEnv,
      stdio: ["pipe", "pipe", "pipe"],
    });
    const outChunks = [];
    let outBytes = 0;
    let errBytes = 0;
    let settled = false;
    let timedOut = false;
    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err);
      else resolvePromise(val);
    };
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
      finish(Error(`Verifier worker timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    child.stdout.on("data", (chunk) => {
      outBytes += chunk.length;
      if (outBytes > WORKER_MAX_OUTPUT_BYTES) {
        child.kill("SIGKILL");
        finish(Error("Verifier worker output exceeded limit"));
        return;
      }
      outChunks.push(chunk);
    });
    child.stderr.on("data", (chunk) => {
      errBytes += chunk.length;
      if (errBytes > 1048576) {
        child.kill("SIGKILL");
        finish(Error("Verifier worker stderr exceeded limit"));
      }
    });
    child.on("error", (err) => finish(err));
    child.on("close", (code) => {
      if (timedOut) return;
      const text = Buffer.concat(outChunks, outBytes).toString("utf8");
      let parsed;
      try {
        parsed = JSON.parse(text);
      } catch {
        finish(Error(`Verifier worker exited with code ${code}`));
        return;
      }
      if (code === 0 && parsed?.ok === true) {
        finish(null, parsed);
      } else {
        finish(Error(parsed?.error || `Verifier worker failed (${code})`));
      }
    });
    child.stdin.on("error", () => {});
    child.stdin.end(JSON.stringify(payload));
  });
}

export async function inspectSourceIsolated(dir, options = {}) {
  const res = await runVerifyWorker("inspect-source", { dir }, options);
  assert(Array.isArray(res.deps));
  return res.deps;
}

export async function freezeIsolated(bytes, context, options = {}) {
  assert(Buffer.isBuffer(bytes) || bytes instanceof Uint8Array);
  assert(bytes.length <= 16777216);
  const res = await runVerifyWorker(
    "freeze",
    {
      bytesBase64: Buffer.from(bytes).toString("base64"),
      context,
      builderDigest: bytes.builderDigest,
    },
    options,
  );
  return {
    data: Buffer.from(res.dataBase64, "base64"),
    artifact_sha256_map: res.artifact_sha256_map,
    total_bytes: res.total_bytes,
    base_image_digest: res.base_image_digest,
  };
}

export function validateActionsTokenUrl(rawUrl, gitOrigin) {
  assert(typeof rawUrl === "string" && rawUrl.length > 0 && rawUrl.length <= 2048);
  assert(typeof gitOrigin === "string" && gitOrigin.length > 0);
  const origin = new URL(gitOrigin);
  assert.equal(origin.protocol, "https:");
  assert.equal(origin.origin, gitOrigin);
  const rawWithoutQuery = rawUrl.split(/[?#]/, 1)[0];
  assert(
    !/%2e|%2f|%5c|\\/i.test(rawWithoutQuery),
    "Encoded traversal rejected in ACTIONS_ID_TOKEN_REQUEST_URL",
  );
  const rawPath = rawWithoutQuery.startsWith(gitOrigin)
    ? rawWithoutQuery.slice(gitOrigin.length)
    : "";
  assert(
    rawPath.startsWith("/api/actions/") && !/(?:^|\/)\.\.?(?:\/|$)/.test(rawPath),
    "Traversal rejected in ACTIONS_ID_TOKEN_REQUEST_URL",
  );
  const url = new URL(rawUrl);
  assert.equal(url.origin, gitOrigin);
  assert(!url.username && !url.password && !url.hash);
  assert(/^\/api\/actions\/[A-Za-z0-9._/-]+$/.test(url.pathname));
  assert(!url.pathname.includes("..") && !url.pathname.includes("//"));
  return url;
}

// Resolve only the immutable event commit. No hooks, filters, submodules,
// credentials or .git metadata enter the bind mount.
export async function buildEvent(env) {
  const {
    GIT_ORIGIN: origin,
    GIT_INTERNAL_ORIGIN: rawInternal,
    GITHUB_REPOSITORY: repo,
    GITHUB_SHA: sha,
    SOURCE_TOKEN: token,
  } = env;
  const url = new URL(origin);
  assert(url.protocol === "https:" && url.origin === origin);
  const internal = rawInternal ?? origin;
  const internalUrl = new URL(internal);
  assert(
    ["http:", "https:"].includes(internalUrl.protocol) &&
      internalUrl.origin === internal &&
      !internalUrl.username &&
      !internalUrl.password &&
      !internalUrl.search &&
      !internalUrl.hash,
  );
  assert(/^[a-z0-9][a-z0-9_.-]*\/[a-z0-9][a-z0-9_.-]*$/i.test(repo) && !repo.includes(".."));
  assert(
    /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(sha) && typeof token === "string" && token.length > 0,
  );
  const work = mkdtempSync(join(tmpdir(), "source-"));
  const tree = join(work, "tree");
  const gitEnv = {
    PATH: process.env.PATH,
    HOME: work,
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_TERMINAL_PROMPT: "0",
    GIT_ALLOW_PROTOCOL: internalUrl.protocol.slice(0, -1),
    GIT_SSL_CAINFO: process.env.GIT_SSL_CAINFO,
  };
  function git(args, extra = {}) {
    return execFileSync(
      "git",
      ["-c", "core.hooksPath=/dev/null", "-c", "http.followRedirects=false", ...args],
      {
        env: { ...gitEnv, ...extra },
        cwd: work,
        maxBuffer: 1048576,
        timeout: 60000,
        stdio: ["ignore", "pipe", "ignore"],
      },
    );
  }
  try {
    mkdirSync(tree, { mode: 0o755 });
    git(["init", "--bare", `--object-format=${sha.length === 40 ? "sha1" : "sha256"}`, "."]);
    git(
      [
        "fetch",
        "--depth=1",
        "--no-tags",
        "--no-recurse-submodules",
        `${internal}/${repo}.git`,
        sha,
      ],
      {
        GIT_CONFIG_COUNT: "1",
        GIT_CONFIG_KEY_0: "http.extraHeader",
        GIT_CONFIG_VALUE_0: `Authorization: Basic ${Buffer.from(`x-access-token:${token}`).toString("base64")}`,
      },
    );
    assert.equal(git(["rev-parse", "--verify", "FETCH_HEAD^{commit}"]).toString().trim(), sha);
    const paths = new TextDecoder("utf-8", { fatal: true })
      .decode(git(["ls-tree", "-r", "-z", "-l", sha]))
      .split("\0");
    assert(paths.pop() === "" && paths.length <= 4096);
    let size = 0;
    for (const row of paths) {
      const m = /^100(?:644|755) blob [0-9a-f]+ +([0-9]+)\t([^\r\n\t]+)$/.exec(row);
      assert(
        m?.[2]
          .split("/")
          .every((p) => p && p !== "." && p !== ".." && !/^\.git(?:$|attributes|modules)/i.test(p)),
      );
      size += Number(m[1]);
      assert(size <= 16777216);
    }
    git(["read-tree", sha]);
    git([`--work-tree=${tree}`, "checkout-index", "--all", `--prefix=${tree}/`]);
    chmodSync(tree, 0o755);
    for (const rel of readdirSync(tree, { recursive: true })) {
      const file = join(tree, rel);
      const st = lstatSync(file);
      assert(!st.isSymbolicLink());
      chmodSync(file, st.isDirectory() ? 0o755 : 0o644);
    }
    assert.equal(
      digest(readFileSync(join(tree, ".forgejo/workflows/release.yml"))),
      digest(readFileSync(join(root, "deploy/forgejo/release.yml"))),
    );
    return await isolatedBuild(tree, env);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

export async function isolatedBuild(directory, env = process.env) {
  const source = realpathSync(directory);
  assert(!source.includes(","));
  assert.equal(process.getuid() === 0, false);
  assert.equal(
    execFileSync("podman", ["info", "--format", "{{.Host.Security.Rootless}}"], {
      encoding: "utf8",
    }).trim(),
    "true",
  );
  const builderDigest = env.BUILDER_IMAGE_DIGEST;
  assert(/^sha256:[a-f0-9]{64}$/.test(builderDigest ?? ""));
  const metadata = JSON.parse(
    execFileSync("podman", ["image", "inspect", builderDigest], { encoding: "utf8" }),
  )[0];
  assert(typeof metadata.Id === "string" && /^(?:sha256:)?[a-f0-9]{64}$/.test(metadata.Id));
  const normalizedId = metadata.Id.startsWith("sha256:") ? metadata.Id : `sha256:${metadata.Id}`;
  assert.equal(normalizedId, builderDigest);
  assert(Array.isArray(metadata.RootFS?.Layers));
  assert.equal(metadata.RootFS.Layers.length, lock.node.diffIds.length + 1);
  assert.deepEqual(metadata.RootFS.Layers.slice(0, lock.node.diffIds.length), lock.node.diffIds);
  assert.equal(metadata.Config?.User, "65534:65534");
  const deps = await inspectSourceIsolated(source);
  const name = `build-${randomUUID()}`;
  let tarballDir;
  let proc;
  let timer;
  let aborted = false;
  try {
    const mounts = [];
    if (deps.length > 0) {
      tarballDir = mkdtempSync(join(tmpdir(), "tarballs-"));
      await fetchLockedTarballs(source, tarballDir, env);
      mounts.push("--mount", `type=bind,src=${realpathSync(tarballDir)},target=/tarballs,ro`);
    }
    const args = [
      "run",
      "--rm",
      "--pull=never",
      "--name",
      name,
      "--network=none",
      "--memory=1024m",
      "--memory-swap=1024m",
      "--cpus=1.0",
      "--pids-limit=128",
      "--read-only",
      "--user",
      "65534:65534",
      "--cap-drop=ALL",
      "--security-opt=no-new-privileges",
      "--tmpfs",
      "/tmp:rw,noexec,nosuid,size=128m",
      "--tmpfs",
      "/out:rw,noexec,nosuid,size=16m,mode=1777",
      "--mount",
      `type=bind,src=${source},target=/src,ro`,
      ...mounts,
      "--workdir",
      "/src",
      "--log-driver=none",
      builderDigest,
    ];
    // stdout is the sole output channel. No writable host mounts or engine socket.
    proc = spawn("podman", args, { stdio: ["ignore", "pipe", "pipe"] });
    let n = 0;
    let log = 0;
    const chunks = [];
    function kill() {
      aborted = true;
      proc.kill("SIGKILL");
    }
    timer = setTimeout(kill, 300000);
    proc.stdout.on("data", (b) => {
      n += b.length;
      if (n > 16777216) kill();
      else chunks.push(b);
    });
    proc.stderr.on("data", (b) => {
      log += b.length;
      if (log > 4194304) kill();
    });
    assert.equal(
      await new Promise((resolvePromise, reject) => {
        proc.on("close", resolvePromise);
        proc.on("error", reject);
      }),
      0,
    );
    assert(!aborted);
    const output = Buffer.concat(chunks);
    Object.defineProperty(output, "builderDigest", { value: builderDigest, enumerable: false });
    return output;
  } finally {
    if (timer) clearTimeout(timer);
    if (aborted && proc) execFileSync("podman", ["rm", "-f", "--ignore", name], { timeout: 10000 });
    if (tarballDir) rmSync(tarballDir, { recursive: true, force: true });
  }
}

export async function freeze(bytes, context) {
  return await freezeCore(bytes, context);
}

export function fetchActionsOidcToken(tokenUrl, requestToken) {
  const target = tokenUrl instanceof URL ? tokenUrl : new URL(String(tokenUrl));
  assert(["http:", "https:"].includes(target.protocol));
  const requester = target.protocol === "https:" ? request : httpRequest;
  return new Promise((resolvePromise, reject) => {
    const req = requester(
      target,
      {
        method: "GET",
        signal: AbortSignal.timeout(5000),
        headers: {
          Authorization: `Bearer ${requestToken}`,
          "Accept-Encoding": "identity",
        },
      },
      (res) => {
        let settled = false;
        const chunks = [];
        let length = 0;
        const done = (error, value) => {
          if (settled) return;
          settled = true;
          if (error) reject(error);
          else resolvePromise(value);
        };
        res.on("error", (error) => done(error));
        if (res.statusCode !== 200) {
          res.resume();
          done(Error(`OIDC token rejected ${res.statusCode}`));
          return;
        }
        if (res.headers["content-encoding"] !== undefined) {
          res.resume();
          done(Error("OIDC token content encoding"));
          return;
        }
        if (
          res.headers["content-length"] !== undefined &&
          (!/^\d+$/.test(String(res.headers["content-length"])) ||
            Number(res.headers["content-length"]) > MAX_OIDC_TOKEN_BYTES)
        ) {
          res.resume();
          done(Error("OIDC token response too large"));
          return;
        }
        res.on("data", (chunk) => {
          length += chunk.length;
          if (length > MAX_OIDC_TOKEN_BYTES) {
            res.destroy();
            done(Error("OIDC token response too large"));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          if (!res.complete) {
            done(Error("OIDC token incomplete"));
            return;
          }
          try {
            const parsed = parseWireJson(
              new TextDecoder("utf8", { fatal: true }).decode(Buffer.concat(chunks, length)),
            );
            assert(
              parsed &&
                typeof parsed === "object" &&
                typeof parsed.value === "string" &&
                parsed.value.length > 0 &&
                parsed.value.length <= MAX_OIDC_TOKEN_BYTES,
            );
            done(null, parsed.value);
          } catch (error) {
            done(error);
          }
        });
      },
    );
    req.on("error", (error) => reject(error));
    req.end();
  });
}

export function fetchBuildContext(ingest, jwt, serviceToken) {
  return new Promise((resolvePromise, reject) => {
    const req = request(
      new URL("/api/v1/internal/catalog/build-context", ingest),
      {
        method: "GET",
        signal: AbortSignal.timeout(10000),
        headers: { Authorization: `Bearer ${jwt}`, "X-Catalog-Service": serviceToken },
      },
      (res) => {
        let settled = false;
        const chunks = [];
        let length = 0;
        const done = (error, value) => {
          if (settled) return;
          settled = true;
          if (error) reject(error);
          else resolvePromise(value);
        };
        res.on("error", (error) => done(error));
        if (res.statusCode !== 200) {
          res.resume();
          done(Error(`Build context rejected ${res.statusCode}`));
          return;
        }
        if (res.headers["content-encoding"] !== undefined) {
          res.resume();
          done(Error("Build context content encoding"));
          return;
        }
        if (Number(res.headers["content-length"] ?? 0) > 65536) {
          res.resume();
          done(Error("Build context too large"));
          return;
        }
        res.on("data", (chunk) => {
          length += chunk.length;
          if (length > 65536) {
            res.destroy();
            done(Error("Build context too large"));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          if (!res.complete) {
            done(Error("Build context incomplete"));
            return;
          }
          try {
            const context = ForgeBuildContextSchema.parse(
              parseWireJson(
                new TextDecoder("utf8", { fatal: true }).decode(Buffer.concat(chunks, length)),
              ),
            );
            done(null, context);
          } catch (error) {
            done(error);
          }
        });
      },
    );
    req.on("error", (error) => reject(error));
    req.end();
  });
}

function postProvenanceDraft(ingest, jwt, serviceToken, data) {
  return new Promise((resolvePromise, reject) => {
    const req = request(
      new URL("/api/v1/internal/catalog/provenance-drafts", ingest),
      {
        method: "POST",
        signal: AbortSignal.timeout(60000),
        headers: {
          Authorization: `Bearer ${jwt}`,
          "X-Catalog-Service": serviceToken,
          "Content-Type": "application/octet-stream",
          "Content-Length": data.length,
        },
      },
      (res) => {
        res.resume();
        res.on("error", reject);
        res.on("end", () =>
          res.statusCode === 202
            ? resolvePromise()
            : reject(Error(`Ingest rejected ${res.statusCode}`)),
        );
      },
    );
    req.on("error", reject);
    req.end(data);
  });
}

export async function submit(env, deps = {}) {
  assert(/^sha256:[a-f0-9]{64}$/.test(env.BUILDER_IMAGE_DIGEST ?? ""));
  const url = validateActionsTokenUrl(env.ACTIONS_ID_TOKEN_REQUEST_URL, env.GIT_ORIGIN);
  const internal = env.GIT_INTERNAL_ORIGIN ?? env.GIT_ORIGIN;
  const internalUrl = new URL(internal);
  assert(
    ["http:", "https:"].includes(internalUrl.protocol) &&
      internalUrl.origin === internal &&
      !internalUrl.username &&
      !internalUrl.password &&
      !internalUrl.search &&
      !internalUrl.hash,
  );
  const ingest = new URL(env.INGEST_ORIGIN);
  assert(
    ingest.origin === env.INGEST_ORIGIN &&
      ingest.protocol === "https:" &&
      env.INGEST_SERVICE_TOKEN?.length >= 32,
  );
  assert(
    typeof env.ACTIONS_ID_TOKEN_REQUEST_TOKEN === "string" &&
      env.ACTIONS_ID_TOKEN_REQUEST_TOKEN.length > 0,
  );
  url.searchParams.set("audience", "daydream-package-ingest");
  const tokenUrl =
    internal === env.GIT_ORIGIN ? url : new URL(`${internal}${url.pathname}${url.search}`);
  const runOidcFetch = deps.fetchActionsOidcToken ?? fetchActionsOidcToken;
  const runContextFetch = deps.fetchBuildContext ?? fetchBuildContext;
  const runBuildEvent = deps.buildEvent ?? buildEvent;
  const runFreeze = deps.freeze ?? freezeIsolated;
  const runPostDraft = deps.postDraft ?? postProvenanceDraft;

  // Authorize repository, maintainer, tag, and builder digest BEFORE cloning or building.
  const value = await runOidcFetch(tokenUrl, env.ACTIONS_ID_TOKEN_REQUEST_TOKEN);
  assert(typeof value === "string" && value.length > 0);
  const context = await runContextFetch(ingest, value, env.INGEST_SERVICE_TOKEN);
  assert(context.builderDigest === env.BUILDER_IMAGE_DIGEST);
  assert(context.sourceCommitSha === env.GITHUB_SHA);
  if (typeof env.GITHUB_REPOSITORY === "string") {
    assert.equal(env.GITHUB_REPOSITORY.split("/")[1], context.slug);
  }
  const output = await runBuildEvent(env);
  assert(output.builderDigest === context.builderDigest);
  const { data } = await runFreeze(output, context);
  // Native service transport. Never send browser headers to the internal listener.
  await runPostDraft(ingest, value, env.INGEST_SERVICE_TOKEN, data);
}
if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url)
  await submit(process.env);
