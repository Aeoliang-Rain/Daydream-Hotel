import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const workspace = fileURLToPath(new URL("../", import.meta.url));
const snapshotFile = join(workspace, "packages/sdk/api-snapshot.json");
const targets = [
  [".", "packages/sdk/dist/index.js"],
  ["./react", "packages/sdk/dist/react.js"],
  ["./testing", "packages/sdk/dist/testing.js"],
];

async function loadExports(file) {
  const mod = await import(pathToFileURL(join(workspace, file)).href);
  return Object.keys(mod).sort();
}

async function loadOrReport(key, file) {
  try {
    return await loadExports(file);
  } catch (error) {
    console.error(`[check-sdk-api] 无法加载 ${key} (${file}): ${String(error)}`);
    return null;
  }
}

async function main() {
  const snapshot = JSON.parse(readFileSync(snapshotFile, "utf8"));
  let failed = false;
  const targetKeys = new Set(targets.map(([key]) => key));
  for (const key of Object.keys(snapshot)) {
    if (!targetKeys.has(key)) {
      console.error(`[check-sdk-api] snapshot 包含多余入口 ${key}: removed`);
      failed = true;
    }
  }
  for (const [key, file] of targets) {
    const actual = await loadOrReport(key, file);
    if (!actual) {
      failed = true;
      continue;
    }
    const recorded = snapshot[key];
    if (!Array.isArray(recorded)) {
      console.error(`[check-sdk-api] ${key}: snapshot 缺少该入口`);
      console.error(`  added: ${actual.join(", ") || "(none)"}`);
      failed = true;
      continue;
    }
    const expected = [...recorded].sort();
    const expectedSet = new Set(expected);
    const actualSet = new Set(actual);
    const added = actual.filter((name) => !expectedSet.has(name));
    const removed = expected.filter((name) => !actualSet.has(name));
    const orderMismatch = JSON.stringify(recorded) !== JSON.stringify(expected);
    if (added.length || removed.length || orderMismatch) {
      console.error(`[check-sdk-api] ${key} (${file}) 与 api-snapshot.json 不一致`);
      if (added.length) console.error(`  added: ${added.join(", ")}`);
      if (removed.length) console.error(`  removed: ${removed.join(", ")}`);
      if (orderMismatch && !added.length && !removed.length) {
        console.error("  order mismatch: snapshot 必须按导出键排序");
      }
      failed = true;
    }
  }
  if (failed) {
    console.error("SDK API snapshot 校验失败");
    process.exitCode = 1;
    return;
  }
  console.log("SDK API snapshot verified");
}

try {
  await main();
} catch (error) {
  console.error(
    `[check-sdk-api] 校验失败: ${error instanceof Error ? error.message : String(error)}`,
  );
  process.exitCode = 1;
}
