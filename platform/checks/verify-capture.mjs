import assert from "node:assert/strict";
import { capture, validCapture } from "../sdk/dist/capture.js";
import { signedExample } from "../verify-sessions.mjs";
export async function verifyCapture(args) {
  const { rpc } = args;
  const ctx = await signedExample(args, "capture", "会话采集测试");
  const { dream, digest } = ctx;
  const call = (command, data, status = 200) => rpc(command, data, "traveler", status, "alice");
  await call("allowProgram", { dream, digest, allow: ["localCompute"] });
  const { epoch, result } = await call("open", ctx);
  ctx.epoch = epoch;
  const row = result.capture[0];
  assert(validCapture(result));
  assert(!validCapture({ ...result, capture: [row, row] }));
  for (const item of [
    { ...row, device: "playback" },
    { ...row, layer: "missing" },
    { ...row, background: 1 },
    { ...row, purpose: "" },
    { ...row, automaticDevice: true },
  ])
    assert(!validCapture({ ...result, capture: [item] }));
  const probe = (device, background, status = 200, extra = {}) =>
    call(
      "check",
      {
        ...ctx,
        validationOnly: true,
        captureProbe: { source: "main", device, background, ...extra },
      },
      status,
    );
  for (const device of ["microphone", "camera", "screen"]) {
    const selected = await probe(device, false);
    assert(selected.result.allowed);
    assert(!("automaticDevice" in selected.result));
    assert.equal(capture.start(device, true).name, "capture.start");
    await probe(device, true, device === "microphone" ? 200 : 403);
  }
  await probe("camera", false, 403, { source: "other" });
  await probe("microphone", false, 400, { automaticDevice: true });
  await probe("mediaPlayback", false, 400);
  await call(
    "check",
    {
      ...ctx,
      epoch: epoch - 1,
      captureProbe: { device: "camera", background: false, source: "main" },
    },
    409,
  );
  async function policy(cap, mode) {
    const { revision } = await rpc("sdkPolicy", { dream }, "admin");
    await rpc("setSdkPolicy", { dream, revision, cap, mode, rules: [] }, "admin");
  }
  const initial = (await probe("microphone", false)).result.revision;
  const camera = (await probe("camera", false)).result.revision;
  await policy("captureMicrophone", "disabled");
  await policy("captureMicrophone", "open");
  assert.notEqual((await probe("microphone", false)).result.revision, initial);
  assert.equal((await probe("camera", false)).result.revision, camera);
  const foreground = (await probe("microphone", false)).result.revision;
  const background = (await probe("microphone", true)).result.revision;
  await policy("captureBackgroundMicrophone", "disabled");
  await policy("captureBackgroundMicrophone", "open");
  assert.equal((await probe("microphone", false)).result.revision, foreground);
  assert.notEqual((await probe("microphone", true)).result.revision, background);
  for (const name of ["Camera", "Screen", "Microphone"]) {
    const device = name.toLowerCase();
    const cap = `captureBackground${name}`;
    await policy(cap, "open");
    await probe(device, true);
    await policy(`capture${name}`, "disabled");
    await probe(device, false, 403);
    await probe(device, true, 403);
    await policy(`capture${name}`, "open");
    await policy(cap, "disabled");
    await probe(device, true, 403);
    await probe(device, false);
    if (name === "Microphone") await policy(cap, "open");
  }
  console.log(
    "Capture: signed scope and six independent policies, defaults, revocation and stale epoch OK",
  );
}
