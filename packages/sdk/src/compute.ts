import type { ConsentDecision } from "@daydream/contracts";
import { encodeBase64, toUint8Array } from "./bytes.js";
import { DaydreamError } from "./errors.js";
import { type ComputeProgressEvent, getRuntimeState, onComputeProgress, rpc } from "./runtime.js";

export type ComputeProgress = ComputeProgressEvent;

export interface ComputeAccessStatus {
  available: boolean;
  granted: boolean;
  consent: ConsentDecision | null;
  wasiVersion?: "none" | "0.2" | "preview1";
  commands: string[];
  maxTimeoutMs?: number;
  maxConcurrency?: number;
  maxOutputBytes?: number;
  [key: string]: unknown;
}

export interface ComputeOutput {
  name?: string;
  virtualPath?: string;
  handleId?: string;
  bytes?: number;
  sizeBytes?: number;
  size?: number;
  mimeType?: string;
}

export interface ComputeResult<T = unknown> {
  ok: boolean;
  degraded: boolean;
  code?: string;
  commandId?: string;
  callId?: string;
  execGeneration?: number;
  slotId?: string;
  exitCode: number;
  stdout: string;
  stdoutText: string;
  stdoutBytes: number;
  stderr: string;
  stderrText: string;
  outputs: ComputeOutput[];
  durationMs?: number;
  timeoutMs?: number;
  data: T | null;
  result: T | null;
  json: T | null;
}

export interface ComputeRunOptions {
  stdin?: string | Uint8Array | Record<string, unknown>;
  signal?: AbortSignal;
  timeoutMs?: number;
  slotId?: string;
}

export interface ComputeRun<T = unknown> extends Promise<ComputeResult<T>> {
  onProgress(callback: (progress: ComputeProgress) => void): ComputeRun<T>;
  cancel(): Promise<boolean>;
}

const COMMAND_ID = /^[a-z][a-z0-9_-]{0,63}$/;

function createUuid(): string {
  const cryptoObj = globalThis.crypto;
  if (cryptoObj && typeof cryptoObj.randomUUID === "function") {
    return cryptoObj.randomUUID();
  }
  const bytes = new Uint8Array(16);
  if (cryptoObj && typeof cryptoObj.getRandomValues === "function") {
    cryptoObj.getRandomValues(bytes);
  } else {
    for (let index = 0; index < bytes.length; index += 1) {
      bytes[index] = Math.floor(Math.random() * 256);
    }
  }
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function normalizeConsent(value: unknown): ConsentDecision | null {
  return value === "granted" || value === "revoked" ? value : null;
}

function normalizeComputeStatus(raw: unknown): ComputeAccessStatus {
  const record =
    raw && typeof raw === "object" && !Array.isArray(raw) ? (raw as Record<string, unknown>) : {};
  const consentRaw = normalizeConsent(record.consent ?? record.decision);
  const available =
    typeof record.available === "boolean"
      ? record.available
      : typeof record.enabled === "boolean"
        ? record.enabled
        : true;
  const granted = typeof record.granted === "boolean" ? record.granted : consentRaw === "granted";
  const consent = consentRaw ?? (granted ? "granted" : null);
  const commands: string[] = [];
  if (Array.isArray(record.commands)) {
    for (const item of record.commands) {
      if (typeof item === "string") {
        commands.push(item);
      } else if (item && typeof item === "object") {
        const candidate =
          (item as Record<string, unknown>).id ?? (item as Record<string, unknown>).commandId;
        if (typeof candidate === "string") commands.push(candidate);
      }
    }
  }
  const wasiVersion =
    record.wasiVersion === "none" ||
    record.wasiVersion === "0.2" ||
    record.wasiVersion === "preview1"
      ? record.wasiVersion
      : undefined;
  const status: ComputeAccessStatus = {
    ...record,
    available,
    granted,
    consent,
    commands,
  };
  if (wasiVersion !== undefined) status.wasiVersion = wasiVersion;
  return status;
}

function grantedFromAck(raw: unknown): boolean {
  if (typeof raw === "boolean") return raw;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return false;
  const record = raw as Record<string, unknown>;
  if (typeof record.granted === "boolean") return record.granted;
  const decision = normalizeConsent(record.decision ?? record.consent);
  return decision === "granted";
}

function normalizeOutput(raw: unknown): ComputeOutput {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {};
  const record = raw as Record<string, unknown>;
  const output: ComputeOutput = {};
  if (typeof record.name === "string") output.name = record.name;
  if (typeof record.virtualPath === "string") output.virtualPath = record.virtualPath;
  if (typeof record.handleId === "string") output.handleId = record.handleId;
  if (typeof record.bytes === "number") output.bytes = record.bytes;
  if (typeof record.sizeBytes === "number") output.sizeBytes = record.sizeBytes;
  if (typeof record.size === "number") output.size = record.size;
  if (typeof record.mimeType === "string") output.mimeType = record.mimeType;
  return output;
}

function parseStdoutData<T>(stdoutText: string): T | null {
  if (stdoutText.length === 0) return null;
  try {
    return JSON.parse(stdoutText) as T;
  } catch {
    return stdoutText as unknown as T;
  }
}

function normalizeResult<T>(raw: unknown): ComputeResult<T> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new DaydreamError("VALIDATION_FAILED", "Invalid compute result");
  }
  const record = raw as Record<string, unknown>;
  const exitCode =
    typeof record.exitCode === "number" && Number.isFinite(record.exitCode) ? record.exitCode : 0;
  const stdoutText =
    typeof record.stdoutText === "string"
      ? record.stdoutText
      : typeof record.stdout === "string"
        ? record.stdout
        : "";
  const stderrText =
    typeof record.stderrText === "string"
      ? record.stderrText
      : typeof record.stderr === "string"
        ? record.stderr
        : "";
  const degraded = record.degraded === true;
  const code = typeof record.code === "string" ? record.code : undefined;
  const ok =
    typeof record.ok === "boolean" ? record.ok : !degraded && code === undefined && exitCode === 0;
  const data =
    record.data !== undefined
      ? (record.data as T)
      : record.json !== undefined
        ? (record.json as T)
        : parseStdoutData<T>(stdoutText);
  const result: ComputeResult<T> = {
    ok,
    degraded,
    exitCode,
    stdout: stdoutText,
    stdoutText,
    stdoutBytes:
      typeof record.stdoutBytes === "number" && Number.isFinite(record.stdoutBytes)
        ? record.stdoutBytes
        : new TextEncoder().encode(stdoutText).length,
    stderr: stderrText,
    stderrText,
    outputs: Array.isArray(record.outputs) ? record.outputs.map(normalizeOutput) : [],
    data,
    result: data,
    json: data,
  };
  if (code !== undefined) result.code = code;
  if (typeof record.commandId === "string") result.commandId = record.commandId;
  if (typeof record.callId === "string") result.callId = record.callId;
  if (typeof record.execGeneration === "number") {
    result.execGeneration = record.execGeneration;
  }
  if (typeof record.slotId === "string") result.slotId = record.slotId;
  if (typeof record.durationMs === "number") result.durationMs = record.durationMs;
  if (typeof record.timeoutMs === "number") result.timeoutMs = record.timeoutMs;
  return result;
}

function abortError(signal: AbortSignal): Error {
  const reason = signal.reason;
  if (reason instanceof Error) return reason;
  const error = new Error("The operation was aborted");
  error.name = "AbortError";
  return error;
}

function raceAbort<T>(
  promise: Promise<T>,
  signal: AbortSignal | undefined,
  onAbort?: () => void,
): Promise<T> {
  if (!signal) return promise;
  if (signal.aborted) {
    onAbort?.();
    return Promise.reject(abortError(signal));
  }
  return new Promise<T>((resolve, reject) => {
    const cleanup = (): void => {
      signal.removeEventListener("abort", abort);
    };
    const abort = (): void => {
      cleanup();
      onAbort?.();
      reject(abortError(signal));
    };
    signal.addEventListener("abort", abort, { once: true });
    promise.then(
      (value) => {
        cleanup();
        resolve(value);
      },
      (error: unknown) => {
        cleanup();
        reject(error);
      },
    );
  });
}

function buildRunArgs(
  commandId: string,
  args: Record<string, unknown>,
  options: ComputeRunOptions,
  slotId: string,
): Record<string, unknown> {
  if (!COMMAND_ID.test(commandId)) {
    throw new DaydreamError("VALIDATION_FAILED", "Invalid command id");
  }
  if (!args || typeof args !== "object" || Array.isArray(args)) {
    throw new DaydreamError("VALIDATION_FAILED", "Invalid command arguments");
  }
  const rpcArgs: Record<string, unknown> = {
    commandId,
    args,
    slotId,
  };
  const stdin = options.stdin;
  if (stdin !== undefined) {
    if (typeof stdin === "string") {
      if (stdin.length > 1048576) {
        throw new DaydreamError("PAYLOAD_TOO_LARGE", "Command stdin exceeds the size limit");
      }
      rpcArgs.stdinText = stdin;
    } else {
      const bytes = toUint8Array(stdin);
      if (bytes) {
        if (bytes.length > 1048576) {
          throw new DaydreamError("PAYLOAD_TOO_LARGE", "Command stdin exceeds the size limit");
        }
        rpcArgs.stdinBase64 = encodeBase64(bytes);
      } else if (stdin && typeof stdin === "object" && !Array.isArray(stdin)) {
        rpcArgs.stdin = stdin;
      } else {
        throw new DaydreamError("VALIDATION_FAILED", "Invalid command stdin");
      }
    }
  }
  if (options.timeoutMs !== undefined) {
    if (typeof options.timeoutMs !== "number" || !Number.isFinite(options.timeoutMs)) {
      throw new DaydreamError("VALIDATION_FAILED", "Invalid command timeout");
    }
    const maxTimeout = Math.min(getRuntimeState().limits.maxCommandTimeoutMs ?? 30000, 30000);
    rpcArgs.timeoutMs = Math.min(
      Math.max(Math.round(options.timeoutMs), 100),
      Math.max(maxTimeout, 100),
    );
  }
  return rpcArgs;
}

export interface ComputeApi {
  getAccessStatus(): Promise<ComputeAccessStatus>;
  requestAccess(): Promise<boolean>;
  run<T = unknown>(
    commandId: string,
    args?: Record<string, unknown>,
    options?: ComputeRunOptions,
  ): ComputeRun<T>;
}

/** Declared WASI compute command helpers. */
export const compute: ComputeApi = {
  async getAccessStatus(): Promise<ComputeAccessStatus> {
    return normalizeComputeStatus(await rpc<unknown>("compute.status", {}));
  },

  async requestAccess(): Promise<boolean> {
    return grantedFromAck(await rpc<unknown>("compute.requestAccess", {}));
  },

  run<T = unknown>(
    commandId: string,
    args: Record<string, unknown> = {},
    options: ComputeRunOptions = {},
  ): ComputeRun<T> {
    const slotId =
      typeof options.slotId === "string" && options.slotId.length > 0 && options.slotId.length <= 64
        ? options.slotId
        : createUuid();
    let callId: string | undefined;
    let settled = false;
    const listeners = new Set<(progress: ComputeProgress) => void>();
    const buffered: ComputeProgress[] = [];
    const emit = (event: ComputeProgress): void => {
      if (settled) return;
      if (typeof event.callId === "string" && callId === undefined) {
        callId = event.callId;
      }
      if (listeners.size === 0) {
        if (buffered.length < 64) buffered.push(event);
        return;
      }
      for (const listener of Array.from(listeners)) {
        try {
          listener(event);
        } catch {
          // A broken progress listener must not block other listeners.
        }
      }
    };
    const unregister = onComputeProgress((event) => {
      const matchesSlot = typeof event.slotId === "string" && event.slotId === slotId;
      const matchesCall =
        callId !== undefined && typeof event.callId === "string" && event.callId === callId;
      const matchesCommand =
        event.slotId === undefined && event.callId === undefined && event.commandId === commandId;
      if (matchesSlot || matchesCall || matchesCommand) emit(event);
    });
    const promise = (async (): Promise<ComputeResult<T>> => {
      try {
        if (options.signal?.aborted) throw abortError(options.signal);
        const rpcArgs = buildRunArgs(commandId, args, options, slotId);
        const raw = await raceAbort(rpc<unknown>("compute.run", rpcArgs), options.signal, () => {
          void rpc<unknown>("compute.cancel", { slotId }).catch(() => {
            // Cancellation after abort is best effort.
          });
        });
        const result = normalizeResult<T>(raw);
        if (result.callId) callId = result.callId;
        return result;
      } finally {
        settled = true;
        unregister();
      }
    })();
    void promise.catch(() => {
      // Callers await the run promise; this prevents duplicate unhandled reports.
    });
    const run = promise as unknown as ComputeRun<T>;
    run.onProgress = (callback: (progress: ComputeProgress) => void): ComputeRun<T> => {
      if (typeof callback === "function") {
        listeners.add(callback);
        if (buffered.length > 0) {
          const pending = buffered.splice(0, buffered.length);
          for (const event of pending) {
            try {
              callback(event);
            } catch {
              // A broken progress listener must not block buffered replay.
            }
          }
        }
      }
      return run;
    };
    run.cancel = async (): Promise<boolean> => {
      if (settled) return false;
      const cancelArgs: Record<string, unknown> = callId ? { callId } : { slotId };
      try {
        const response = await rpc<unknown>("compute.cancel", cancelArgs);
        if (response && typeof response === "object" && !Array.isArray(response)) {
          const record = response as Record<string, unknown>;
          return record.cancelled === true || record.canceled === true;
        }
        return false;
      } catch {
        return false;
      }
    };
    return run;
  },
};
