// Exercise the traveler's production browser execution path in Node. Only the
// Worker transport, Web Locks, screen dimensions and disk store are test ports.
// This checks neither browser isolation nor IndexedDB durability or encryption.
import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Worker } from "node:worker_threads";

const web = createRequire(new URL("../../apps/web/package.json", import.meta.url));
const sources = fileURLToPath(new URL("../../apps/web/v2/", import.meta.url));
const capabilities = ["dreams", "localCompute", "localState"];

// Runs and Engine reserve non-blocking leases, including across a restart.
function locks() {
  const held = new Set();
  return {
    async request(name, options, task) {
      assert.equal(options.ifAvailable, true);
      if (held.has(name)) return task(null);
      held.add(name);
      try {
        return await task({ name });
      } finally {
        held.delete(name);
      }
    },
  };
}

// Synchronous read/modify/write for this single-controller fixture. Always read
// from disk, including after closing the Run and discarding its in-memory state.
function store(dir, { instance, id }) {
  const file = (key) =>
    join(dir, createHash("sha256").update(JSON.stringify([instance, id, key])).digest("hex"));
  const get = (key) => (existsSync(file(key)) ? JSON.parse(readFileSync(file(key))) : undefined);
  return {
    persistent: true,
    get,
    update(key, mutate, guard) {
      const next = mutate(get(key));
      guard();
      writeFileSync(file(key), JSON.stringify(next), { mode: 0o600 });
      return next;
    },
  };
}

export async function creatorRuntime(root) {
  // A standalone builder check may have only pg and the compiled SDK. CI must
  // require the Web workspace. Never convert a build or runtime error to a skip.
  let path;
  try {
    path = web.resolve("esbuild");
  } catch (error) {
    if (process.env.TEST_CREATOR_RUNTIME === "1" || error.code !== "MODULE_NOT_FOUND") throw error;
    return null;
  }
  const { buildSync } = web(path);
  const dir = mkdtempSync(join(root, "creator-"));
  const bundle = (name, contents, options = {}) => {
    const outfile = join(dir, name);
    buildSync({
      stdin: { contents, resolveDir: sources },
      bundle: true,
      platform: "node",
      format: "esm",
      target: "node22",
      outfile,
      ...options,
    });
    return outfile;
  };
  const worker = bundle(
    "worker.mjs",
    `import "./StudioWorker";
     import { parentPort } from "node:worker_threads";
     globalThis.postMessage = (value) => parentPort.postMessage(value);
     parentPort.on("message", data => globalThis.onmessage({ data }));`,
  );
  const entry = bundle(
    "runtime.mjs",
    `export { Runs } from "./browser/run";
     export { requireAccess } from "./browser/access";
     export { ReadPermissions } from "./browser/objects";
     export { assess } from "./ShelfCompatibility";`,
    {
      banner: { js: "export const ports = {};" },
      define: {
        "import.meta.env.VITE_PRODUCT": '"traveler"',
        Worker: "ports.Worker",
        "navigator.locks": "ports.locks",
        "window.screen": "ports.screen",
      },
    },
  );
  const { Runs, ReadPermissions, requireAccess, assess, ports } = await import(pathToFileURL(entry));
  ports.locks = locks();
  ports.screen = { availWidth: 1280, availHeight: 800 };
  ports.Worker = class extends Worker {
    constructor(url) {
      assert(url.pathname.endsWith("/StudioWorker.ts"));
      super(worker, { env: {}, execArgv: [] });
      this.on("message", (data) => this.onmessage({ data }));
      this.on("error", (e) => this.onerror(e));
      this.on("messageerror", (e) => this.onmessageerror(e));
    }
  };

  return (account, cloud) => {
    const profile = { ...account, context: randomUUID(), webCapabilities: capabilities };
    const vault = store(dir, profile);
    const reads = new ReadPermissions(vault, profile, () => assert.fail("Unexpected privacy prompt"));
    const runs = new Runs(profile, vault, reads);
    const signal = new AbortController().signal;
    const open = async (identity, entry, load, previous) => {
      const env = {
        platform: "web",
        device: "desktop",
        input: ["pointer"],
        width: 840,
        height: 560,
        mode: "fullscreen",
      };
      const fit = (backend) =>
        assess(entry, { ...env, backend }, 49, "fullscreen", undefined, capabilities);
      assert.equal(fit("browser").mode, "fullscreen");
      assert.match(fit("remote").blocked, /本地存储/);
      const data = previous ? { ...identity, restart: previous.restart } : identity;
      requireAccess(profile, "open", data);
      const { result, local, epoch } = await runs.open(data, signal, load);
      const { session } = local;
      const { dream, digest } = identity;
      const fixed = { ...identity, epoch, session };
      const send = async (body, { status = 200, target = digest } = {}) => {
        const payload = { ...fixed, ...body };
        requireAccess(profile, "local", payload);
        let checks = 0;
        const answer = await runs.local(payload, signal, async (probe) => {
          checks++;
          assert.deepEqual(probe, { ...identity, epoch, validationOnly: true });
          requireAccess(profile, "check", probe);
          const checked = await cloud("check", probe, status);
          if (checked.error) throw Error(checked.error);
          assert.equal(checked.state, target === digest ? "CURRENT" : "UPDATE_AVAILABLE");
          assert.equal(checked.target, target);
          return checked;
        });
        assert.equal(checks, 1);
        return answer;
      };
      const attached = await send({
        method: "attach",
        owner: local.owner,
        frontend: result.defaultFrontend,
      });
      for (const name of ["notes.append", "notes.list"]) {
        assert(attached.actions.some((a) => a.name === name && a.layer === "notebook"));
      }
      return {
        restart: { digest, session, epoch },
        invoke(name, input = {}, options = {}) {
          const request = options.request ?? randomUUID();
          return send(
            { method: "invoke", channel: attached.channel, name, version: 1, input, request },
            options,
          );
        },
        async close() {
          assert.equal(runs.release({ dream, session }), true);
          assert.equal((await cloud("close", { dream })).closed, true);
        },
      };
    };
    return {
      open,
      dispose() {
        runs.clear();
        reads.close();
      },
    };
  };
}
