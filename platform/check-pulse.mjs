// The source kit's bundled example only. Feed synthetic packets, never an audio device.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { runInNewContext } from "node:vm";
const { layers, actions, capture } = JSON.parse(readFileSync(join(process.argv[2], "dream.json"), "utf8"));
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
// Run the signed local processor for both the request and the display decision.
// A frontend interaction by itself has no authority to use the microphone.
function invoke(payload) {
  const data = Buffer.from(JSON.stringify(payload));
  const off = ddh_input(data.length);
  new Uint8Array(memory.buffer, off, data.length).set(data);
  const raw = ddh_invoke();
  return JSON.parse(
    Buffer.from(memory.buffer, Number(raw >> 32n), Number(raw & 0xffffffffn)).toString(),
  );
}
function dispatch(intent, operation) {
  const request = { phase: "dispatch", source: "main", intent };
  const { call } = invoke(request);
  assert.equal(call.name, operation);
  assert.equal(call.version, 1);
  assert.ok(layers.meter.intents.some((rule) =>
    rule.source === "main" && rule.intent === intent.name && rule.operation === operation
  ));
  assert.equal(invoke({ ...request, source: "other" }).error, "UNSUPPORTED");
  return call;
}
function present(intent, call, value) {
  return invoke({ phase: "present", source: "main", intent, call, value }).value;
}
assert.equal(start.name, "meter.begin");
assert.deepEqual(Object.keys(start.input), []);
const opening = dispatch(start, "capture.process");
assert.equal(opening.input.device, "microphone");
assert.equal(opening.input.background, false);
assert.equal(capture[0].device, opening.input.device);
assert.equal(capture[0].background, opening.input.background);
assert.equal(capture[0].processor.layer, "meter");
assert.equal(capture[0].processor.action, action.name);
assert.equal(invoke({
  phase: "dispatch", source: "main", intent: { ...start, input: { background: true } },
}).error, "UNSUPPORTED");
for (const error of ["DEVICE_PERMISSION_DENIED", "POLICY_DENIED", "CAPTURE_BUSY"]) {
  const refusal = ui.receive({ name: start.name, value: present(start, opening, { error }) }, initial).state;
  assert.equal(refusal.session, undefined);
  assert.equal(refusal.packets, 0);
  assert.ok(ui.view(refusal).text.includes(error));
}
const session = "capture-a";
const begin = (session) => {
  const value = present(start, opening, { session, hidden: "private" });
  assert.deepEqual(value, { session });
  return ui.receive({ name: start.name, value }, initial).state;
};
let current = begin(session);
let state = {};
function packet(sequence, n) {
  const input = {
    mime: "audio/webm",
    sequence,
    bytesBase64: Buffer.alloc(n, 65).toString("base64"),
  };
  return invoke({ name: action.name, version: action.version, input, state, revision: sequence });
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
assert.equal(stop.name, "meter.end");
assert.equal(stop.input.session, session);
const closing = dispatch(stop, "capture.stop");
assert.deepEqual(closing.input, { session });
const idle = ui.receive({
  name: stop.name, value: present(stop, closing, { stopped: true }),
}, current).state;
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
