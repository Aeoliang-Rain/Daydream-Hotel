// The source kit's bundled example only. Feed synthetic packets, never an audio device.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { runInNewContext } from "node:vm";
const { layers, actions } = JSON.parse(readFileSync(join(process.argv[2], "dream.json"), "utf8"));
const bytes = (name) => Buffer.from(layers[name].body, "base64url");
const ui = runInNewContext(`${bytes("main").toString()};Dream`, Object.create(null), {
  timeout: 800,
});
const { instance } = await WebAssembly.instantiate(bytes("meter"), {});
const { ddh_input, ddh_invoke, memory } = instance.exports;
const [action] = actions;
assert.equal(action.name, "meter.packet");
assert.equal(action.permission, "compute");
const initial = ui.connect().state;
const start = ui.interact("start", initial).call;
assert.equal(start.name, "capture.process");
assert.equal(start.input.device, "microphone");
assert.equal(start.input.background, false);
for (const error of ["DEVICE_PERMISSION_DENIED", "POLICY_DENIED", "CAPTURE_BUSY"]) {
  const refusal = ui.receive({ name: start.name, value: { error } }, initial).state;
  assert.equal(refusal.session, undefined);
  assert.equal(refusal.packets, 0);
  assert.ok(ui.view(refusal).text.includes(error));
}
const session = "capture-a";
const begin = (session) => ui.receive({ name: start.name, value: { session } }, initial).state;
let current = begin(session);
let state = {};
function packet(sequence, n) {
  const input = {
    mime: "audio/webm",
    sequence,
    bytesBase64: Buffer.alloc(n, 65).toString("base64"),
  };
  const data = Buffer.from(
    JSON.stringify({
      name: action.name,
      version: action.version,
      input,
      state,
      revision: sequence,
    }),
  );
  const off = ddh_input(data.length);
  new Uint8Array(memory.buffer, off, data.length).set(data);
  const raw = ddh_invoke();
  return JSON.parse(
    Buffer.from(memory.buffer, Number(raw >> 32n), Number(raw & 0xffffffffn)).toString(),
  );
}
for (const [sequence, size] of [1, 2, 3, 128].entries()) {
  const result = packet(sequence, size);
  state = result.state;
  const event = {
    name: "capture.result",
    value: { session, device: "microphone", sequence, result: result.value },
  };
  current = ui.receive(event, current).state;
  assert.equal(current.packets, sequence + 1);
  assert.equal(current.size, size);
  assert.equal(ui.receive(event, begin("capture-b")).state, undefined);
  assert.ok(!JSON.stringify(current).includes("bytesBase64"));
}
assert.equal(current.total, 134);
assert.equal(packet(0, 1).error, "SEQUENCE");
assert.equal(packet(4, 9217).error, "MALFORMED");
const stop = ui.interact("stop", current).call;
assert.equal(stop.name, "capture.stop");
assert.equal(stop.input.session, session);
const idle = ui.receive({ name: stop.name, value: { stopped: true } }, current).state;
assert.equal(ui.view(idle).actions[0].id, "start");
const ended = {
  name: "capture.ended",
  value: { session, device: "microphone", reason: "CAPTURE_STOPPED" },
};
assert.equal(ui.receive(ended, begin("capture-b")).state, undefined);
assert.equal(ui.receive(ended, current).state.session, "");
console.log(
  "Pulse kit JS/TS and Rust: simulated denial events, ordered buffers, counts, stop and stale events OK",
);
