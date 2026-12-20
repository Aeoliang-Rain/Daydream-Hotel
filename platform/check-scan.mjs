// Only execute the checked-in sample included in the source kit.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { runInNewContext } from "node:vm";
const root = process.argv[2];
const read = (name) => JSON.parse(readFileSync(join(root, name), "utf8"));
const { layers, actions } = read("dream.json");
const api = read("actions.json");
assert.equal(api.protocolVersion, 5);
assert.equal(api.manifestVersion, 1);
assert.deepEqual(
  api.actions,
  actions.map((a) => ({ ...a, role: "local" })),
);
const bytes = (k) => Buffer.from(layers[k].body, "base64url");
const { instance } = await WebAssembly.instantiate(bytes("scan"), {});
const { ddh_input: input, ddh_invoke: invoke, memory } = instance.exports;
function call(name, payload = {}, state = {}, version = 1) {
  const body = Buffer.from(JSON.stringify({ name, version, input: payload, state, revision: 0 }));
  const start = input(body.length);
  new Uint8Array(memory.buffer, start, body.length).set(body);
  const out = invoke();
  return JSON.parse(
    Buffer.from(memory.buffer, Number(out >> 32n), Number(out & 0xffffffffn)).toString(),
  );
}
const ui = runInNewContext(`${bytes("main").toString()};Dream`, Object.create(null), {
  timeout: 800,
});
const initial = ui.connect(actions, {}).state;
assert.equal(ui.view(initial).actions[0].id, "choose");
const selected = ui.interact("choose", initial).call;
assert.equal(selected.name, "scan.begin");
assert.equal(selected.temporaryFile, true);
assert.equal(selected.input.file, "");
const file = Buffer.from("星轨云鲸\n".repeat(511));
const open = () => call(selected.name, { file: file.toString("base64url") }, {}, selected.version);
let result = open();
assert.equal(result.value.total, file.length);
let progress = 0;
while (result.value.active) {
  const reply = ui.receive({ name: "scan.step", value: result.value }, {});
  const item = ui.interact(ui.view(reply.state).actions[0].id).call;
  result = call(item.name, item.input, result.state, item.version);
  assert.ok(result.value.done > progress);
  progress = result.value.done;
}
assert.equal(progress, file.length);
assert.equal(result.value.lines, 511);
assert.deepEqual(result.state, {});
const abort = ui.interact("cancel").call;
const cancelled = call(abort.name, abort.input, open().state, abort.version);
assert.deepEqual(cancelled.state, {});
assert.equal(cancelled.value.active, false);
assert.equal(
  ui.view(ui.receive({ name: abort.name, value: cancelled.value }, initial).state).actions[0].id,
  "choose",
);
for (const [name, payload, expected] of [
  ["scan.step", {}, "NO_TASK"],
  ["scan.begin", { file: "AQ==" }, "BAD_FILE"],
  ["scan.begin", { file: Buffer.alloc(8193).toString("base64url") }, "FILE_LIMIT"],
]) {
  const { error } = call(name, payload, cancelled.state);
  assert.equal(error, expected);
  assert.ok(api.actions.find((a) => a.name === name).errors.includes(error));
  const failed = ui.receive({ name, error }, initial);
  assert.ok(ui.view(failed.state).text.includes(error));
}
assert.equal(call("scan.begin", { file: "AQ", extra: true }).error, "UNSUPPORTED");
assert.equal(call("scan.step", {}, {}, 2).error, "UNSUPPORTED");
console.log(
  "Guest kit JS/TS and Rust: manifest parity, staged progress, cancellation, release, bounds and errors OK",
);
