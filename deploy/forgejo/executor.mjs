import assert from "node:assert/strict";
import { constants } from "node:fs";
import { lstat, open, readdir, realpath, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { submit } from "./build.mjs";
import { parseNpmFetchConfig } from "./npm-fetch.mjs";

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
for (;;) {
  for (const name of await readdir(root)) {
    if (!/^job\.[a-zA-Z0-9]{8}$/.test(name)) continue;
    const dir = join(root, name);
    try {
      if (
        !(await lstat(dir)).isDirectory() ||
        (await realpath(dir)) !== dir ||
        (await lstat(join(dir, "result")).catch(() => false))
      )
        continue;
      const file = await open(
        join(dir, "ready"),
        constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
      );
      let result = "failure";
      try {
        const info = await file.stat();
        assert(info.isFile() && info.nlink === 1 && info.size < 32768);
        const [repo, sha, source, url, token, end, ...rest] = (await file.readFile("utf8")).split(
          "\n",
        );
        assert(!end && !rest.length && token && source);
        await submit({
          ...process.env,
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
      await writeFile(join(dir, "result"), result, { flag: "wx", mode: 0o600 });
    } catch (error) {
      if (error.code !== "ENOENT") console.error("Executor queue error", error.code);
    }
  }
  await delay(200);
}
