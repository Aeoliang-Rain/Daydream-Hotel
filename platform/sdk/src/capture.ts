import type { Invocation } from "./program.js";

export type CaptureDevice = "microphone" | "camera" | "screen";
export type CaptureDeclaration = {
  layer: string;
  device: CaptureDevice;
  /** May request continuation of an already started capture when switching dreams. */
  background: boolean;
  purpose: string;
  processor?: { layer: string; action: string; purpose: string };
};
export type CapturePacket = {
  session: string;
  device: CaptureDevice;
  mime: string;
  sequence: number;
  bytesBase64: string;
};
export function validCapture(program: {
  capture?: CaptureDeclaration[];
  layers: Record<
    string,
    {
      role: string;
      kind?: string;
      allow?: string[];
      interface?: number;
      requires?: Record<string, number>;
    }
  >;
  requirements?: { localState?: string };
  actions?: import("./program.js").Action[];
}) {
  const rows = program.capture;
  function validProcessor(r: CaptureDeclaration) {
    const p = r.processor;
    if (p === undefined) return true;
    if (
      !p ||
      Object.keys(p).length !== 3 ||
      typeof p.layer !== "string" ||
      typeof p.action !== "string" ||
      typeof p.purpose !== "string" ||
      p.purpose.trim() !== p.purpose ||
      [...p.purpose].length < 4 ||
      [...p.purpose].length > 160 ||
      /[\p{Cc}\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/u.test(p.purpose)
    )
      return false;
    const receiver = program.layers[p.layer];
    const sender = program.layers[r.layer];
    const a = program.actions?.find((row) => row.name === p.action);
    return (
      receiver?.role === "local" &&
      receiver.kind === "wasm" &&
      !program.requirements?.localState &&
      sender?.requires?.[p.layer] === receiver.interface &&
      sender?.allow?.includes(p.action) &&
      a?.layer === p.layer &&
      a.version === 1 &&
      a.risk === "low" &&
      a.permission === "compute" &&
      a.audience.length === 1 &&
      a.audience[0] === "ui" &&
      Object.keys(a.input).length === 3 &&
      a.input.bytesBase64 === "string" &&
      a.input.sequence === "integer" &&
      a.input.mime === "string"
    );
  }
  return (
    rows === undefined ||
    (Array.isArray(rows) &&
      rows.length <= 30 &&
      rows.every(
        (r) =>
          r &&
          Object.keys(r).every((k) =>
            ["layer", "device", "background", "purpose", "processor"].includes(k),
          ) &&
          typeof r.layer === "string" &&
          validProcessor(r) &&
          program.layers[r.layer]?.role === "frontend" &&
          ["microphone", "camera", "screen"].includes(r.device) &&
          typeof r.background === "boolean" &&
          typeof r.purpose === "string" &&
          r.purpose === r.purpose.trim() &&
          [...r.purpose].length >= 4 &&
          [...r.purpose].length <= 160 &&
          !/[\p{Cc}\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/u.test(r.purpose),
      ) &&
      new Set(rows.map((r) => JSON.stringify([r.layer, r.device]))).size === rows.length)
  );
}
/** Only continue when switching dreams inside a visible hotel. */
export function captureScope(device: CaptureDevice, background: boolean) {
  return { device, background };
}
function action(name: string, input: Record<string, unknown>): Invocation {
  return { name: `capture.${name}`, version: 1, input };
}
/** Start only from a foreground user action. One device per request.
 * receive({name:"capture.chunk", value: CapturePacket}) delivers ordered
 * segments of one recording. A stopped session must never resume implicitly.
 * Starting screen capture always presents the system chooser. */
export const capture = {
  status: (device: CaptureDevice, background = false) =>
    action("status", captureScope(device, background)),
  start: (device: CaptureDevice, background = false) =>
    action("start", captureScope(device, background)),
  process: (device: CaptureDevice, background = false) =>
    action("process", captureScope(device, background)),
  stop: (session: string) => action("stop", { session }),
};
