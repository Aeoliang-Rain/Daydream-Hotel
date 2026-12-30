import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { chmodSync, readFileSync } from "node:fs";
import { createServer } from "node:net";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { rustInput } from "./sdk/bin/source.mjs";

const hash = (v) => createHash("sha256").update(v).digest("hex");
const notes = fileURLToPath(new URL("./fixtures/programs/notes/", import.meta.url));
const read = (f) => readFileSync(join(notes, f));
const wasm = JSON.parse(read("dream.json"));
const rust = JSON.parse(rustInput(notes, "local/notes.wasm", read));
function input(change = {}, bad = false) {
  const pkg = structuredClone(wasm);
  const bytes = Buffer.from(JSON.stringify({ ...rust, ...change }));
  Object.assign(pkg.layers.notebook, {
    kind: "rust",
    body: bytes.toString("base64url"),
    sha256: hash(bytes),
  });
  if (bad) pkg.layers.notebook.sha256 = "0".repeat(64);
  return JSON.stringify(pkg);
}
export async function run({ db, root, start, stop, serve, rpc, a, b, queue, get, cancel, until }) {
  assert.equal(process.platform, "linux");
  const home = process.env.TEST_RUST_KIT;
  const worker = fileURLToPath(new URL("./rust-node/worker.py", import.meta.url));
  const socket = join(root, "rust.sock");
  let mode = "normal";
  let count = 0;
  let waiting;
  const server = createServer((s) => {
    s.on("error", () => {});
    let data = Buffer.alloc(0);
    s.on("data", (chunk) => {
      data = Buffer.concat([data, chunk]);
      if (data.length < 68 || data.length < 68 + data.readUInt32BE(0)) return;
      if (data.readUInt32BE(0) > 0) {
        count++;
        if (mode === "wait") {
          waiting = s;
          return;
        }
      }
      const p = spawn("/usr/bin/python3", ["-I", worker, home], {
        env: { PATH: "/usr/bin", TMPDIR: root },
        cwd: root,
        stdio: ["pipe", "pipe", "inherit"],
      });
      s.on("close", () => p.stdin.destroy());
      p.stdin.on("error", () => s.destroy());
      p.stdin.write(data);
      p.stdout.pipe(s);
    });
  });
  const settings = async (allowWasm, allowRust) => {
    const { revision } = await rpc("buildPolicy");
    const args = { allowWasm, allowRust, revision };
    await rpc("setBuildPolicy", args, 403);
    await rpc("setBuildPolicy", args, 403, "old");
    const v = await rpc("setBuildPolicy", args, 200, "admin");
    await rpc("setBuildPolicy", args, 409, "admin");
    assert.deepEqual([v.allowWasm, v.allowRust, v.revision], [allowWasm, allowRust, revision + 1]);
  };
  const task = async (dream, n, status, why) => {
    const id = await queue(dream, n);
    const j = await until(async () => {
      const j = await get(id);
      return !["building", "queued"].includes(j?.status) && j;
    }, 50000);
    assert.equal(j.status, status, JSON.stringify([j.status, j.failure]));
    assert.equal(j.failure, why);
    return j;
  };
  const initial = await rpc("buildPolicy");
  assert.deepEqual(
    [initial.allowWasm, initial.allowRust, initial.rustOnline],
    [true, false, false],
  );
  serve(101, input());
  serve(102, JSON.stringify(wasm));
  await task(a, 101, "blocked", "RUST_DISABLED");
  await settings(false, false);
  await task(b, 102, "blocked", "WASM_DISABLED");
  await task(a, 101, "blocked", "RUST_DISABLED");
  await settings(false, true);
  await task(a, 101, "unavailable", "RUST_NODE");
  console.log(
    "S6.4 defaults, disabled routes, reauthentication, revision conflict and absent node OK",
  );
  await stop();
  server.listen(socket);
  await once(server, "listening");
  chmodSync(socket, 0o600);
  try {
    await start(socket);
    await until(async () => (await rpc("buildPolicy")).rustOnline);
    await task(b, 102, "blocked", "WASM_DISABLED");
    const j = await task(a, 101, "verified");
    assert.equal(
      j.recipe.layers.notebook.source,
      hash(Buffer.from(JSON.parse(input()).layers.notebook.body, "base64url")),
    );
    const { manifest: m } = (
      await db.query("SELECT manifest FROM edition WHERE dream_id=$1 AND digest=$2", [a, j.digest])
    ).rows[0];
    assert.equal(m.layers.notebook.kind, "wasm");
    // Execute only the fixed notes fixture after ABI verification.
    const append = async (pkg, name = "notes.append", text = "hello") => {
      const module = await WebAssembly.instantiate(
        Buffer.from(pkg.layers.notebook.body, "base64url"),
        {},
      );
      const { memory, ddh_input, ddh_invoke } = module.instance.exports;
      const data = Buffer.from(
        JSON.stringify({
          name,
          input: { text },
          state: { lines: ["first"] },
        }),
      );
      const at = ddh_input(data.length);
      new Uint8Array(memory.buffer, at, data.length).set(data);
      const result = ddh_invoke();
      return JSON.parse(
        Buffer.from(memory.buffer, Number(result >> 32n), Number(result & 0xffffffffn)),
      );
    };
    const result = await append(m);
    assert.deepEqual(result.state.lines, ["first", "hello"]);
    assert.deepEqual(result, await append(wasm));
    for (const [name, text] of [
      ["not.declared", ""],
      ["notes.append", ""],
    ]) {
      const rejected = await append(m, name, text);
      assert.deepEqual(rejected, await append(wasm, name, text));
      assert(!rejected.state && (rejected.error || rejected.value?.notice));
    }
    console.log(
      "S6.4 identical local and node guest behavior for notes.append and persisted output",
    );

    assert.equal(
      hash(Buffer.from(m.layers.notebook.body, "base64url")),
      j.recipe.layers.notebook.wasm,
    );
    assert(!JSON.stringify(j).includes("pub fn"));
    assert(!JSON.stringify(m).includes(JSON.parse(input()).layers.notebook.body));
    const args = { dream: a, digest: j.digest, policy: "compatible" };
    await rpc("publish", args, 403, "second");
    await settings(true, false);
    await rpc("publish", args, 403);
    const j2 = await task(b, 102, "verified");
    await rpc("publish", { dream: b, digest: j2.digest, policy: "compatible" }, 403, "second");
    await rpc("publish", { dream: b, digest: j2.digest, policy: "compatible" });
    await settings(true, true);
    serve(101, input({ lib: "bad" }));
    await rpc("publish", args, 409);
    serve(101, input());
    await rpc("publish", args);
    assert.equal(
      (await db.query("SELECT COUNT(*)::int n FROM event_log WHERE action='publish'")).rows[0].n,
      2,
    );
    console.log(
      "S6.4 both routes compiled, same ABI validation, both signed and published. Source unchanged, no rust in runnable package, unauthorized publication, switched policy and source drift rejected",
      j.digest,
      j2.digest,
    );
    serve(103, input({ lib: 'include_str!("/etc/passwd");' }));
    await task(a, 103, "invalid", "RUST_SOURCE");
    serve(104, input({ lib: "pub fn wrong(){missing_symbol();}" }));
    await task(a, 104, "invalid", "E0425");
    serve(105, input({ lib: "pub fn missing_abi(){}" }));
    await task(a, 105, "invalid", "INVALID_MODULE");
    serve(106, input({ lock: "bad" }));
    await task(a, 106, "invalid", "INVALID_PROGRAM");
    serve(107, input({}, true));
    await task(a, 107, "invalid", "LAYER_DIGEST_MISMATCH");
    serve(109, input({ lib: `mod bindings;\n${rust.lib}`, bindings: "pub const F:bool=true;" }));
    serve(
      110,
      input({ lib: `include!("bindings.rs");\n${rust.lib}`, bindings: "pub const F:bool=true;" }),
    );
    for (const n of [109, 110]) {
      const id = await queue(a, n);
      await until(async () => {
        const j = await get(id);
        if (["queued", "building"].includes(j?.status)) return false;
        assert(["duplicate", "verified"].includes(j.status), String(j.failure));
        return true;
      });
    }
    console.log("S6.4 named and included bindings accepted");
    mode = "wait";
    serve(108, input());
    const id = await queue(a, 108);
    await until(() => waiting);
    const closed = once(waiting, "end");
    await cancel(await get(id));
    await closed;
    waiting.destroy();
    assert.equal((await get(id)).status, "cancelled");
    assert.equal(count, 7);
    console.log(
      "S6.4 lock drift, invalid input hash, path deny, rustc diagnosis, invalid ABI, cancellation disconnect and task count OK",
    );
  } finally {
    await stop();
    await new Promise((resolve) => server.close(resolve));
  }
}
