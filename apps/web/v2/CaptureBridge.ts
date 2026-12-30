import {
  type CaptureDeclaration,
  type CapturePacket,
  type CaptureDevice as Device,
  captureScope,
} from "../../../platform/sdk/src/capture";
import type { Invocation, Program } from "../../../platform/sdk/src/program";

import { type DeviceAuth, deviceGrant, revokedDevice } from "./DeviceGrant";

export type Intent = Pick<CaptureDeclaration, "device" | "background" | "purpose" | "processor">;
type Decision = { allowed: boolean; automaticDevice?: boolean; revision: string };
export type CaptureEvent =
  | { name: "capture.chunk"; value: CapturePacket }
  | {
      name: "capture.result";
      value: Pick<CapturePacket, "session" | "device" | "sequence"> & { result: unknown };
    }
  | { name: "capture.ended"; value: { session: string; device: Device; reason: string } };
// Some Android WebViews accept the default video settings and then stop
// before the first packet. Choose the supported WebM encoder up front.
// Never retry or reacquire the stream after an encoder or permission error.
export function recordingOptions(
  device: Device,
  android: boolean,
  supported: (type: string) => boolean,
): MediaRecorderOptions {
  if (device === "microphone") return { audioBitsPerSecond: 64000 };
  const options: MediaRecorderOptions = { videoBitsPerSecond: 384000 };
  const webm = "video/webm;codecs=vp8";
  if (android && supported(webm)) options.mimeType = webm;
  return options;
}

export interface CaptureDriver {
  active(): boolean;
  connected?(): boolean;
  visible(): boolean;
  foreground(): boolean;
  available(intent: Intent): boolean;
  verify(intent: Intent, signal: AbortSignal, auth: DeviceAuth): Promise<Decision>;
  release?(intent: Intent, auth: DeviceAuth): Promise<void>;
  prepare?(
    intent: Intent,
    signal: AbortSignal,
    dreamCall?: string,
  ): Promise<(chunk: CapturePacket) => Promise<unknown>>;
  request(intent: Intent, automatic: boolean, signal: AbortSignal): Promise<MediaStream>;
  record(device: Device, s: MediaStream): MediaRecorder;
  indicator(intent: Intent, track: MediaStreamTrack, stop: () => void): () => void;
  deliver(event: CaptureEvent, valid: () => boolean): Promise<void>;
}
const close = (stream?: MediaStream) => {
  for (const track of stream?.getTracks() ?? []) track.stop();
};
function fault(code: string): never {
  throw Error(code);
}
function reason(error: unknown) {
  if (error instanceof Error && /^[A-Z][A-Z_]+$/.test(error.message)) return error.message;
  switch ((error as Error)?.name) {
    case "AbortError":
      return "CAPTURE_DECLINED";
    case "NotAllowedError":
    case "SecurityError":
      return "DEVICE_PERMISSION_DENIED";
    case "NotFoundError":
    case "NotReadableError":
      return "DEVICE_UNAVAILABLE";
    default:
      return "CAPTURE_STOPPED";
  }
}
// One instance per verified dream frontend. Handles, prompts, streams and
// buffered segments are discarded together on navigation/account change.
export function captureBridge(program: Program, layer: string, driver: CaptureDriver) {
  type Slot = {
    session: string;
    stop: (why: string) => void;
    refresh: () => void;
    automatic: boolean;
    started: boolean;
  };
  const jobs = new Map<Device, Slot>();
  let closed = false;
  const alive = () => !closed && driver.active();
  // An ended event contains no media. It also clears UI state after hiding the host.
  const connected = () => !closed && (driver.connected?.() ?? driver.active());
  function stopAll(why = "CAPTURE_STOPPED") {
    for (const job of jobs.values()) job.stop(why);
  }
  async function start(intent: Intent, dreamCall?: string) {
    const grant = deviceGrant(dreamCall);
    let revision: string;
    if (jobs.has(intent.device) || [...jobs.values()].some((v) => !v.started))
      fault("CAPTURE_BUSY");
    const session = crypto.randomUUID();
    const hold = new AbortController();
    const signal = hold.signal;
    let stream: MediaStream | undefined;
    let recorder: MediaRecorder | undefined;
    let remove: (() => void) | undefined;
    let chain = Promise.resolve();
    let pending = 0;
    let sequence = 0;
    let deadline = 0;
    let review: Promise<void> | undefined;
    let background = false;
    // Cancellation is a completion value. Only the caller-facing invocation
    // reports a failure, including when a system picker rejects later.
    let cancel: (why: string) => void = () => {};
    const cancelled = new Promise<string>((resolve) => {
      cancel = resolve;
    });
    const timeout = setTimeout(() => stop("CAPTURE_EXPIRED"), 90000);
    const valid = () =>
      !signal.aborted && alive() && (driver.visible() || (intent.background && slot.started));
    const slot: Slot = { session, stop, refresh, automatic: false, started: false };
    jobs.set(intent.device, slot);
    function stop(why: string) {
      if (signal.aborted) return;
      jobs.delete(intent.device);
      hold.abort();
      const end = grant.finish();
      if (end) void driver.release?.(intent, end).catch(() => {});
      clearTimeout(timeout);
      clearInterval(timer);
      remove?.();
      if (recorder) {
        recorder.ondataavailable = null;
        recorder.onerror = null;
        recorder.onstop = null;
        try {
          if (recorder.state !== "inactive") recorder.stop();
        } catch {}
      }
      close(stream);
      if (!slot.started) cancel(why);
      else if (connected())
        void driver
          .deliver(
            { name: "capture.ended", value: { session, device: intent.device, reason: why } },
            connected,
          )
          .catch(() => {});
    }
    async function verify() {
      const result = await driver.verify(intent, signal, grant.next());
      if (
        !valid() ||
        !result.allowed ||
        result.revision !== revision ||
        (slot.automatic && result.automaticDevice !== true)
      )
        fault("CAPTURE_REVOKED");
      deadline = performance.now() + 2500;
    }
    function renew() {
      review ??= verify()
        .catch((e) => stop(reason(e)))
        .finally(() => {
          review = undefined;
        });
      return review;
    }
    function refresh() {
      if (!valid()) {
        stop("CAPTURE_STOPPED");
        return;
      }
      if (!slot.started) return;
      const hidden = !driver.visible();
      if (performance.now() > deadline + 2500) {
        stop("CAPTURE_EXPIRED");
        return;
      }
      if (!review && (background !== hidden || performance.now() >= deadline)) {
        background = hidden;
        void renew();
      }
    }
    async function begin() {
      const check = await driver.verify(intent, signal, grant.next());
      if (!alive() || !driver.foreground() || !check.allowed || signal.aborted)
        fault("FOREGROUND_REQUIRED");
      if (!/^\d+$/.test(check.revision)) fault("CAPTURE_REVOKED");
      revision = check.revision;
      // Background continuation requires separate explicit consent. Screen
      // capture always needs the system chooser in a fresh user gesture.
      slot.automatic =
        check.automaticDevice === true && !intent.background && intent.device !== "screen";
      const process = intent.processor
        ? await driver.prepare?.(intent, signal, dreamCall)
        : undefined;
      if (intent.processor && !process) fault("NATIVE_REQUIRED");
      if (signal.aborted || !valid() || !driver.foreground()) fault("CAPTURE_STOPPED");
      const media = await driver.request(intent, slot.automatic, signal);
      if (!alive() || !driver.visible() || signal.aborted) {
        close(media);
        fault("CAPTURE_STOPPED");
      }
      stream = media;
      const [track] = media.getTracks();
      if (
        !track ||
        media.getTracks().length !== 1 ||
        track.readyState !== "live" ||
        track.kind !== (intent.device === "microphone" ? "audio" : "video")
      )
        fault("DEVICE_UNAVAILABLE");
      track.addEventListener("ended", () => stop("DEVICE_ENDED"), { once: true, signal });
      remove = driver.indicator(intent, track, () => stop("CAPTURE_STOPPED"));
      await verify();
      if (!driver.visible() || signal.aborted) fault("CAPTURE_STOPPED");
      const writer = driver.record(intent.device, media);
      recorder = writer;
      writer.onerror = () => stop("DEVICE_UNAVAILABLE");
      writer.onstop = () => stop("DEVICE_ENDED");
      writer.ondataavailable = ({ data }) => {
        if (!data.size || signal.aborted) return;
        pending += data.size;
        if (pending > 1024 * 1024) {
          stop("CAPTURE_OVERFLOW");
          return;
        }
        chain = chain
          .then(async () => {
            if (signal.aborted) return;
            const bytes = new Uint8Array(await data.arrayBuffer());
            const chunk = process ? 9216 : 12288;
            for (let i = 0; i < bytes.length; i += chunk) {
              refresh();
              if (!valid()) return;
              // Validate the effective grant again after buffering. A brief
              // revoke/reopen between heartbeats must discard the segment.
              await renew();
              if (!valid()) return;
              const packet = {
                session,
                device: intent.device,
                sequence: sequence++,
                mime: writer.mimeType,
                bytesBase64: btoa(String.fromCharCode(...bytes.subarray(i, i + chunk))),
              };
              if (process) {
                const result = await process(packet);
                if (!valid()) return;
                await renew();
                if (!valid()) return;
                await driver.deliver(
                  {
                    name: "capture.result",
                    value: { session, device: intent.device, sequence: packet.sequence, result },
                  },
                  valid,
                );
              } else await driver.deliver({ name: "capture.chunk", value: packet }, valid);
            }
          })
          .catch((e) => stop(process ? reason(e) : "CAPTURE_OVERFLOW"))
          .finally(() => {
            pending -= data.size;
          });
      };
      writer.start(500);
      slot.started = true;
      clearTimeout(timeout);

      return { session, device: intent.device, mime: writer.mimeType };
    }
    const timer = setInterval(refresh, 200);
    try {
      const result = await Promise.race([begin(), cancelled]);
      if (typeof result === "string") fault(result);
      return result;
    } catch (error) {
      stop(reason(error));
      throw Error(reason(error));
    }
  }
  async function invoke(call: Invocation, gesture: boolean, dreamCall?: string) {
    if (!alive() || call.version !== 1) fault("SESSION_CLOSED");
    const input = call.input;
    if (call.name === "capture.stop") {
      const slot = [...jobs.values()].find((s) => s.session === input.session);
      if (!slot) fault("SESSION_CLOSED");
      slot.stop("CAPTURE_STOPPED");
      return { stopped: true };
    }
    const declaration = program.capture?.find(
      (d) => d.layer === layer && d.device === input.device,
    );
    if (
      !declaration ||
      typeof input.background !== "boolean" ||
      (!declaration.background && input.background) ||
      Object.keys(input).some((k) => k !== "device" && k !== "background")
    )
      fault("UNDECLARED_OPERATION");
    if (
      (call.name === "capture.process" && !declaration.processor) ||
      (call.name === "capture.start" && declaration.processor)
    )
      fault("UNDECLARED_OPERATION");
    const intent = {
      ...captureScope(declaration.device, input.background),
      purpose: declaration.purpose,
      ...(declaration.processor ? { processor: declaration.processor } : {}),
    };
    if (call.name === "capture.status") {
      if (!driver.available(intent)) return { supported: false };
      const result = await driver.verify(intent, new AbortController().signal, { dreamCall });
      return {
        supported: alive() && result.allowed === true,
        active: jobs.get(intent.device)?.started === true,
      };
    }
    if (
      (call.name !== "capture.start" && call.name !== "capture.process") ||
      !gesture ||
      !driver.foreground()
    )
      fault("FOREGROUND_REQUIRED");
    if (!driver.available(intent)) fault("DEVICE_UNAVAILABLE");
    return start(intent, dreamCall);
  }
  return {
    invoke,
    recheck() {
      for (const slot of jobs.values()) slot.refresh();
    },
    revokeDevice(event?: Event) {
      for (const [device, slot] of jobs) {
        const permission = device === "microphone" ? "foregroundMicrophone" : "foregroundCamera";
        if (slot.automatic && revokedDevice(event, permission)) slot.stop("CAPTURE_REVOKED");
      }
    },
    stopAll,
    dispose() {
      closed = true;
      stopAll();
    },
  };
}
