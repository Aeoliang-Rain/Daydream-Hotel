import { expect, it } from "vitest";
import pulse from "../../../platform/fixtures/programs/pulse/dream.json";
import { checkCommand } from "../../../platform/sdk/src/business-commands";
import { capture } from "../../../platform/sdk/src/capture";
import { clipboard } from "../../../platform/sdk/src/clipboard";
import { resolveBusiness } from "../../../platform/sdk/src/local-business";
import { location } from "../../../platform/sdk/src/location";
import type { Invocation, Program } from "../../../platform/sdk/src/program";

const source = "main";
const device = "microphone";
const startDevice = "f9159c95-b148-4612-ac75-d21f935cf1a6";

// Exercise the SDK's WASM reply checks with a simulated module decision.
async function decision(call: Invocation, scope: string, raw = false) {
  const program = structuredClone(pulse) as unknown as Program;
  if (raw)
    program.capture = [{ layer: source, device, background: false, purpose: "Check device" }];
  program.location = [
    { layer: source, modes: ["once"], precision: ["coarse"], purpose: "Show nearby places" },
  ];
  program.clipboard = [{ layer: source, read: ["text", "image"], write: ["text"] }];
  const intent = { name: "sample.device", version: 1, input: {} };
  program.layers.meter!.intents = [
    { intent: intent.name, operation: call.name, scope, purpose: "Inspect a device", source },
  ];
  const request = await resolveBusiness(program, source, intent, async () => ({ call }));
  const steps = new Map<string, string>();
  return {
    request,
    check: (data: Record<string, unknown>) =>
      checkCommand(program, source, request, "check", { validationOnly: true, ...data }, steps),
  };
}

it("uses the declared capture processor for status without granting a device session", async () => {
  const { check } = await decision(capture.status(device), device);
  const captureProbe = { source, device, background: false };
  const expected = { captureProbe: { ...captureProbe, processor: "meter" } };
  expect(() => check({ captureProbe })).toThrow("OPERATION_DENIED");
  expect(() => check({ captureProbe: { ...captureProbe, processor: "other" } })).toThrow(
    "OPERATION_DENIED",
  );
  expect(() => check({ ...expected, startDevice })).toThrow("OPERATION_DENIED");
  check(expected);
  expect(() => check(expected)).toThrow("OPERATION_DENIED");
});

it("keeps status for an unprocessed device separate from processor requests", async () => {
  const { check } = await decision(capture.status(device), device, true);
  const captureProbe = { source, device, background: false };
  expect(() => check({ captureProbe: { ...captureProbe, processor: "meter" } })).toThrow(
    "OPERATION_DENIED",
  );
  check({ captureProbe });
});

it("does not turn a location status check into a session", async () => {
  const { check } = await decision(location.status("once", "coarse"), "once");
  const locationProbe = { source, mode: "once", precision: "coarse" };
  expect(() => check({ locationProbe, startDevice })).toThrow("OPERATION_DENIED");
  check({ locationProbe });
});

it("checks only the requested clipboard direction and never starts a session for status", async () => {
  const { check } = await decision(clipboard.status("read", "text"), "text");
  const clipboardProbe = { source, direction: "read", format: "text", bytes: 0 };
  expect(() => check({ clipboardProbe, startDevice })).toThrow("OPERATION_DENIED");
  expect(() => check({ clipboardProbe: { ...clipboardProbe, direction: "write" } })).toThrow(
    "OPERATION_DENIED",
  );
  check({ clipboardProbe });
});

it("releases an opaque clipboard handle under the empty WASM scope only", async () => {
  const call = clipboard.release("temporary-image");
  const { request } = await decision(call, "");
  expect(request).toEqual({ module: "meter", call });
  await expect(decision(call, "image")).rejects.toThrow("MODULE_UNDECLARED");
});
