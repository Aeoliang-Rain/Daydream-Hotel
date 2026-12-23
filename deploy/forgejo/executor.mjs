import assert from "node:assert/strict";
import { constants } from "node:fs";
import { lstat, open, readdir, realpath } from "node:fs/promises";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { pathToFileURL } from "node:url";
import { submit } from "./build.mjs";
import { parseNpmFetchConfig } from "./npm-fetch.mjs";

const O_NOFOLLOW = constants.O_NOFOLLOW ?? 0;
const O_DIRECTORY = constants.O_DIRECTORY ?? 0;
const O_NONBLOCK = constants.O_NONBLOCK ?? 0;
const WRITE_FLAGS = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | O_NOFOLLOW;

async function verifyJobDirUnchanged(dir, expectedStat) {
  const current = await lstat(dir);
  if (
    !current.isDirectory() ||
    current.isSymbolicLink() ||
    current.dev !== expectedStat.dev ||
    current.ino !== expectedStat.ino
  ) {
    return false;
  }
  const resolved = await realpath(dir);
  return resolved === dir;
}

async function writeResultSafely(dir, dirStat, dirHandle, result) {
  if (!(await verifyJobDirUnchanged(dir, dirStat))) {
    throw Object.assign(Error("Job directory replaced during execution"), {
      code: "ESYMLINK_TOCTOU",
    });
  }
  const target =
    process.platform === "linux" && dirHandle
      ? `/proc/self/fd/${dirHandle.fd}/result`
      : join(dir, "result");
  const out = await open(target, WRITE_FLAGS, 0o600);
  try {
    if (process.platform !== "linux" && !(await verifyJobDirUnchanged(dir, dirStat))) {
      throw Object.assign(Error("Job directory replaced while writing result"), {
        code: "ESYMLINK_TOCTOU",
      });
    }
    await out.writeFile(result, "utf8");
    await out.sync();
  } finally {
    await out.close();
  }
}

export async function processJobDir(root, name, runSubmit = submit, baseEnv = process.env) {
  if (!/^job\.[a-zA-Z0-9]{8}$/.test(name)) return false;
  const dir = join(root, name);
  let dirHandle;
  try {
    const initial = await lstat(dir);
    if (
      !initial.isDirectory() ||
      initial.isSymbolicLink() ||
      (await realpath(dir)) !== dir ||
      (await lstat(join(dir, "result")).catch(() => false))
    )
      return false;
    let dirStat = initial;
    if (process.platform === "linux") {
      dirHandle = await open(dir, constants.O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
      dirStat = await dirHandle.stat();
      if (dirStat.dev !== initial.dev || dirStat.ino !== initial.ino) {
        return false;
      }
    }
    const readyPath =
      process.platform === "linux" && dirHandle
        ? `/proc/self/fd/${dirHandle.fd}/ready`
        : join(dir, "ready");
    const file = await open(readyPath, constants.O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    let result = "failure";
    try {
      const info = await file.stat();
      assert(info.isFile() && info.nlink === 1 && info.size < 32768);
      const [repo, sha, source, url, token, end, ...rest] = (await file.readFile("utf8")).split(
        "\n",
      );
      assert(!end && !rest.length && token && source);
      await runSubmit({
        ...baseEnv,
        GITHUB_REPOSITORY: repo,
        GITHUB_SHA: sha,
        SOURCE_TOKEN: source,
        ACTIONS_ID_TOKEN_REQUEST_URL: url,
        ACTIONS_ID_TOKEN_REQUEST_TOKEN: token,
      });
      result = "success";
    } catch (error) {
      console.error(
        "Submission failed",
        error.code ?? error.name,
        error.stack
          ?.split("\n")
          .find((line) => line.includes("build.mjs:"))
          ?.split("build.mjs:")
          .pop(),
      );
    } finally {
      await file.close();
    }
    await writeResultSafely(dir, dirStat, dirHandle, result);
    return true;
  } catch (error) {
    if (error.code !== "ENOENT") console.error("Executor queue error", error.code);
    return false;
  } finally {
    if (dirHandle) await dirHandle.close();
  }
}

async function main() {
  assert.equal(process.getuid() === 0, false);
  assert.equal(process.versions.node.split(".")[0], "24");
  assert(process.env.INGEST_SERVICE_TOKEN?.length >= 32);
  assert(/^sha256:[a-f0-9]{64}$/.test(process.env.BUILDER_IMAGE_DIGEST ?? ""));
  if (process.env.EXTERNAL_NPM_REGISTRY_ORIGIN) {
    parseNpmFetchConfig(process.env);
  }
  for (const address of [process.env.INGEST_ORIGIN, process.env.GIT_ORIGIN]) {
    const url = new URL(address);
    assert(url.origin === address && url.protocol === "https:");
  }
  if (process.env.GIT_INTERNAL_ORIGIN) {
    const url = new URL(process.env.GIT_INTERNAL_ORIGIN);
    assert(
      url.origin === process.env.GIT_INTERNAL_ORIGIN &&
        ["http:", "https:"].includes(url.protocol) &&
        !url.username &&
        !url.password &&
        !url.search &&
        !url.hash,
    );
  }
  const root = await realpath(process.env.REQUEST_DIRECTORY);
  const rootStat = await lstat(root);
  assert(rootStat.isDirectory() && !rootStat.isSymbolicLink());
  assert.equal(rootStat.uid, process.getuid());
  assert.equal(rootStat.mode & 0o077, 0);
  for (;;) {
    for (const name of await readdir(root)) {
      await processJobDir(root, name);
    }
    await delay(200);
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  await main();
}
