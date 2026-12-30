import { afterEach, expect, test, vi } from "vitest";
import { type CaptureDevice, capture, captureScope } from "../../../platform/sdk/src/capture";
import type { Program } from "../../../platform/sdk/src/program";
import { type CaptureDriver, type Intent, captureBridge, recordingOptions } from "./CaptureBridge";
const devices: CaptureDevice[] = ["microphone", "camera", "screen"];
function setup(automatic = true) {
  vi.useFakeTimers();
  const streams: { device: string; stop: ReturnType<typeof vi.fn>; end: () => void }[] = [];
  const prompts: { device: string; automatic: boolean }[] = [];
  const indicators = new Set<string>();
  const state = {
    alive: true,
    visible: true,
    device: automatic,
    allowed: true,
    available: true,
    denied: false,
    revision: "1",
  };
  const model = {
    capture: devices.map((device) => ({
      layer: "main",
      ...captureScope(device, true),
      purpose: "记录设备采集测试片段",
    })),
  } as Program;
  const deliver = vi.fn(async () => {});
  const verify = vi.fn(async () => ({
    allowed: state.allowed,
    automaticDevice: state.device,
    revision: state.revision,
  }));
  const driver: CaptureDriver = {
    active: () => state.alive,
    visible: () => state.visible,
    foreground: () => state.visible && state.alive,
    available: () => state.available,
    verify,
    request: async ({ device }: Intent, automatic: boolean) => {
      prompts.push({ device, automatic });
      if (state.denied) throw new DOMException("denied", "NotAllowedError");
      const events = new EventTarget();
      const stop = vi.fn();
      const track = Object.assign(events, {
        kind: device === "microphone" ? "audio" : "video",
        readyState: "live",
        stop,
      });
      streams.push({ device, stop, end: () => events.dispatchEvent(new Event("ended")) });
      return { getTracks: () => [track] } as unknown as MediaStream;
    },
    record: () =>
      ({
        state: "recording",
        start: vi.fn(),
        stop: vi.fn(),
        mimeType: "audio/webm",
      }) as unknown as MediaRecorder,
    indicator: ({ device }) => {
      indicators.add(device);
      return () => indicators.delete(device);
    },
    deliver,
  };
  const bridge = captureBridge(model, "main", driver);
  return { state, streams, prompts, indicators, verify, bridge, driver, model, deliver };
}
afterEach(() => {
  vi.useRealTimers();
});
test("signed scope, app prompts and system grants remain distinct", async () => {
  const { bridge, state, prompts, indicators, model, driver } = setup();
  const mic = capture.start("microphone");
  await expect(bridge.invoke(mic, false)).rejects.toThrow("FOREGROUND_REQUIRED");
  await expect(captureBridge(model, "other", driver).invoke(mic, true)).rejects.toThrow(
    "UNDECLARED_OPERATION",
  );
  state.available = false;
  await expect(bridge.invoke(mic, true)).rejects.toThrow("DEVICE_UNAVAILABLE");
  state.available = true;
  state.allowed = false;
  await expect(bridge.invoke(mic, true)).rejects.toThrow();
  expect(prompts).toHaveLength(0);
  state.allowed = true;
  state.denied = true;
  await expect(bridge.invoke(mic, true)).rejects.toThrow("DEVICE_PERMISSION_DENIED");
  await vi.advanceTimersByTimeAsync(60000);
  expect(prompts).toEqual([{ device: "microphone", automatic: true }]);
  expect(indicators.size).toBe(0);
  state.denied = false;
  await bridge.invoke(mic, true);
  bridge.revokeDevice();
  expect(indicators.size).toBe(0);
  state.device = false;
  await bridge.invoke(mic, true);
  expect(prompts.at(-1)?.automatic).toBe(false);
  bridge.revokeDevice();
  expect(indicators.size).toBe(1);
  bridge.dispose();
});
test("only individually approved background microphone survives a tab change", async () => {
  const { bridge, state, prompts, indicators, streams } = setup();
  await bridge.invoke(capture.start("camera"), true);
  await bridge.invoke(capture.start("microphone", true), true);
  await bridge.invoke(capture.start("screen"), true);
  expect(prompts.map((p) => p.automatic)).toEqual([true, false, false]);
  state.visible = false;
  bridge.recheck();
  expect([...indicators]).toEqual(["microphone"]);
  expect(streams.map((s) => s.stop.mock.calls.length)).toEqual([1, 0, 1]);
  await expect(bridge.invoke(capture.start("screen"), true)).rejects.toThrow("FOREGROUND_REQUIRED");
  state.visible = true;
  await vi.advanceTimersByTimeAsync(450);
  expect([...indicators]).toEqual(["microphone"]);
  await bridge.invoke(capture.start("screen"), true);
  expect(prompts.filter((p) => p.device === "screen" && !p.automatic)).toHaveLength(2);
  state.allowed = false;
  await vi.advanceTimersByTimeAsync(3000);
  expect(indicators.size).toBe(0);
  expect(streams.every((s) => s.stop.mock.calls.length === 1)).toBe(true);
  bridge.dispose();
});
test("a late system decision cannot resurrect a stopped, switched or revoked session", async () => {
  const { bridge, state, driver, indicators, streams } = setup();
  const request = driver.request;
  let finish: () => void = () => {};
  driver.request = async (...args) => {
    await new Promise<void>((resolve) => {
      finish = resolve;
    });
    return request(...args);
  };
  const queued = bridge.invoke(capture.start("microphone"), true);
  await vi.advanceTimersByTimeAsync(1);
  bridge.revokeDevice();
  await expect(queued).rejects.toThrow("CAPTURE_REVOKED");
  finish();
  await vi.advanceTimersByTimeAsync(1);
  expect(streams[0]?.stop).toHaveBeenCalledOnce();
  expect(indicators.size).toBe(0);
  driver.request = request;
  await bridge.invoke(capture.start("camera"), true);
  streams.at(-1)?.end();
  expect(indicators.size).toBe(0);
  await bridge.invoke(capture.start("camera"), true);
  state.alive = false;
  await vi.advanceTimersByTimeAsync(200);
  expect(indicators.size).toBe(0);
  state.alive = true;
  await vi.advanceTimersByTimeAsync(4000);
  expect(indicators.size).toBe(0);
  bridge.dispose();
});
test("one-stop release includes all devices regardless of a previous explicit approval", async () => {
  const { bridge, streams, indicators } = setup(false);
  for (const device of devices) await bridge.invoke(capture.start(device, true), true);
  bridge.stopAll();
  expect(indicators.size).toBe(0);
  expect(streams.every((s) => s.stop.mock.calls.length === 1)).toBe(true);
  bridge.dispose();
});
test("hiding the hotel releases every track and clears session UI without sending media", async () => {
  const { bridge, state, driver, indicators, deliver, streams } = setup();
  driver.connected = () => true;
  const mic = await bridge.invoke(capture.start("microphone", true), true);
  state.alive = false;
  bridge.recheck();
  expect(streams[0]?.stop).toHaveBeenCalledOnce();
  expect(indicators.size).toBe(0);
  expect(deliver).toHaveBeenCalledExactlyOnceWith(
    {
      name: "capture.ended",
      value: {
        session: (mic as { session: string }).session,
        device: "microphone",
        reason: "CAPTURE_STOPPED",
      },
    },
    expect.any(Function),
  );
  state.alive = true;
  await bridge.invoke(capture.start("camera"), true);
  driver.connected = () => false;
  state.alive = false;
  bridge.recheck();
  expect(deliver).toHaveBeenCalledOnce();
  expect(streams[1]?.stop).toHaveBeenCalledOnce();
  bridge.dispose();
});
test("a dismissed picker and a late cancellation release the slot for a fresh request", async () => {
  const { bridge, driver, indicators, streams } = setup(false);
  const original = driver.request;
  const dismiss = () => new DOMException("cancel", "AbortError");
  driver.request = async () => {
    throw dismiss();
  };
  await expect(bridge.invoke(capture.start("screen"), true)).rejects.toThrow("CAPTURE_DECLINED");
  expect(indicators.size).toBe(0);
  let cancel!: () => void;
  driver.request = () =>
    new Promise((_, reject) => {
      cancel = () => reject(dismiss());
    });
  const result = bridge.invoke(capture.start("screen"), true);
  const stopped = expect(result).rejects.toThrow("CAPTURE_STOPPED");
  await vi.advanceTimersByTimeAsync(0);
  bridge.stopAll();
  await stopped;
  cancel();
  await vi.advanceTimersByTimeAsync(0);
  driver.request = original;
  await expect(bridge.invoke(capture.start("screen"), true)).resolves.toMatchObject({
    device: "screen",
  });
  expect(indicators.size).toBe(1);
  bridge.dispose();
  expect(streams[0]?.stop).toHaveBeenCalledOnce();
  expect(indicators.size).toBe(0);
  expect(vi.getTimerCount()).toBe(0);
});

test("global release also cancels an unresolved permission picker", async () => {
  const { bridge, driver, streams, indicators } = setup();
  await bridge.invoke(capture.start("microphone"), true);
  const request = driver.request;
  let finish: () => void = () => {};
  driver.request = async (...args) => {
    await new Promise<void>((resolve) => {
      finish = resolve;
    });
    return request(...args);
  };
  const pending = bridge.invoke(capture.start("screen"), true);
  await vi.advanceTimersByTimeAsync(1);
  bridge.stopAll();
  await expect(pending).rejects.toThrow("CAPTURE_STOPPED");
  finish();
  await vi.advanceTimersByTimeAsync(1);
  expect(indicators.size).toBe(0);
  expect(streams).toHaveLength(2);
  expect(streams.every((s) => s.stop.mock.calls.length === 1)).toBe(true);
  bridge.dispose();
});

test("Android requests VP8 only when available and preserves microphone defaults", () => {
  const supported = vi.fn(() => true);
  expect(recordingOptions("microphone", true, supported)).toEqual({ audioBitsPerSecond: 64000 });
  expect(recordingOptions("camera", false, supported)).toEqual({ videoBitsPerSecond: 384000 });
  expect(supported).not.toHaveBeenCalled();
  for (const video of ["camera", "screen"] as const) {
    expect(recordingOptions(video, true, supported)).toEqual({
      mimeType: "video/webm;codecs=vp8",
      videoBitsPerSecond: 384000,
    });
    expect(recordingOptions(video, true, () => false)).toEqual({ videoBitsPerSecond: 384000 });
  }
});

test("a device grant never substitutes for a signed module declaration", async () => {
  const { model, bridge, driver, prompts } = setup(false);
  const call = capture.process("microphone");
  await expect(bridge.invoke(call, true)).rejects.toThrow("UNDECLARED_OPERATION");
  const spec = model.capture?.[0];
  if (!spec) throw Error("missing declaration");
  spec.processor = { layer: "speech", action: "speech.packet", purpose: "提取音频能量" };
  await expect(bridge.invoke(capture.start("microphone"), true)).rejects.toThrow(
    "UNDECLARED_OPERATION",
  );
  await expect(bridge.invoke(call, false)).rejects.toThrow("FOREGROUND_REQUIRED");
  await expect(bridge.invoke(call, true)).rejects.toThrow("NATIVE_REQUIRED");
  expect(prompts).toHaveLength(0);
  expect(driver.prepare).toBeUndefined();
});
test("ordered capture packets reach only the approved processor, foreground exit aborts it", async () => {
  const { model, state, driver, bridge, deliver, streams } = setup(false);
  const spec = model.capture?.[0];
  if (!spec) throw Error("missing declaration");
  spec.processor = { layer: "speech", action: "speech.packet", purpose: "提取音频能量" };
  const recorder = driver.record("microphone", {} as MediaStream);
  driver.record = () => recorder;
  const signal = vi.fn();
  const process = vi.fn(async () => ({ energy: 7 }));
  driver.prepare = async (intent, stop) => {
    expect(intent.processor).toEqual(spec.processor);
    stop.addEventListener("abort", signal, { once: true });
    return process;
  };
  await bridge.invoke(capture.process("microphone"), true);
  const bytes = new Uint8Array(10000);
  recorder.ondataavailable?.({
    data: { size: bytes.length, arrayBuffer: async () => bytes.buffer },
  } as BlobEvent);
  await vi.advanceTimersByTimeAsync(10);
  expect(process).toHaveBeenCalledTimes(2);
  expect(process).toHaveBeenNthCalledWith(
    1,
    expect.objectContaining({ sequence: 0, mime: "audio/webm" }),
  );
  expect(process).toHaveBeenNthCalledWith(2, expect.objectContaining({ sequence: 1 }));
  expect(deliver).toHaveBeenCalledTimes(2);
  expect(deliver).toHaveBeenCalledWith(
    expect.objectContaining({
      name: "capture.result",
      value: expect.objectContaining({ result: { energy: 7 } }),
    }),
    expect.any(Function),
  );
  expect(JSON.stringify(deliver.mock.calls)).not.toContain("bytesBase64");
  state.visible = false;
  bridge.recheck();
  expect(signal).toHaveBeenCalledTimes(1);
  expect(streams[0]?.stop).toHaveBeenCalledOnce();
  bridge.dispose();
});
test("revocation while the module is busy discards the final result", async () => {
  const { model, state, driver, bridge, deliver } = setup(false);
  const spec = model.capture?.[0];
  if (!spec) throw Error("missing declaration");
  spec.processor = { layer: "speech", action: "speech.packet", purpose: "提取音频能量" };
  const recorder = driver.record("microphone", {} as MediaStream);
  driver.record = () => recorder;
  let finish: () => void = () => {};
  driver.prepare = async () => async () =>
    new Promise((resolve) => {
      finish = () => resolve({ energy: 5 });
    });
  await bridge.invoke(capture.process("microphone"), true);
  recorder.ondataavailable?.({
    data: { size: 1, arrayBuffer: async () => new ArrayBuffer(1) },
  } as BlobEvent);
  await vi.advanceTimersByTimeAsync(10);
  state.allowed = false;
  await vi.advanceTimersByTimeAsync(3000);
  finish();
  await vi.advanceTimersByTimeAsync(10);
  expect(deliver).toHaveBeenCalledWith(
    expect.objectContaining({ name: "capture.ended" }),
    expect.any(Function),
  );
  expect(JSON.stringify(deliver.mock.calls)).not.toContain("energy");
  bridge.dispose();
});

test("revoking one automatic permission leaves independent devices running", async () => {
  const { bridge, streams, indicators } = setup();
  await bridge.invoke(capture.start("microphone"), true);
  await bridge.invoke(capture.start("camera"), true);
  const revoke = (permission: string) =>
    bridge.revokeDevice(
      new CustomEvent("hotel-device-revoked", { detail: { revoked: [permission] } }),
    );
  revoke("notifications");
  expect(indicators.size).toBe(2);
  revoke("foregroundCamera");
  expect([...indicators]).toEqual(["microphone"]);
  expect(streams[1]?.stop).toHaveBeenCalledOnce();
  revoke("foregroundMicrophone");
  expect(indicators.size).toBe(0);
  bridge.dispose();
});

test("an intervening policy revoke discards buffered packets before delivery", async () => {
  const { bridge, state, driver, indicators, deliver } = setup(false);
  const recorder = driver.record("microphone", {} as MediaStream);
  driver.record = () => recorder;
  await bridge.invoke(capture.start("microphone"), true, "from-module");
  state.revision = "2";
  recorder.ondataavailable?.({
    data: { size: 1, arrayBuffer: async () => new ArrayBuffer(1) },
  } as BlobEvent);
  await vi.advanceTimersByTimeAsync(5);
  expect(indicators.size).toBe(0);
  expect(deliver).toHaveBeenCalledExactlyOnceWith(
    expect.objectContaining({ name: "capture.ended" }),
    expect.any(Function),
  );
  bridge.dispose();
});
