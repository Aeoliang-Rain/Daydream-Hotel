import type { LocationPermissionLevel } from "@daydream/contracts";
import { DaydreamError } from "./errors.js";
import { rpc } from "./runtime.js";

export interface LocationOptions {
  desiredAccuracy?: LocationPermissionLevel;
  timeoutMs?: number;
}

export interface LocationPosition {
  latitude: number;
  longitude: number;
  accuracyMeters: number;
  precision: LocationPermissionLevel;
  timestamp: number;
}

export type HapticKind = "light" | "medium" | "heavy" | "success" | "warning" | "error";

export interface ClipboardApi {
  writeText(text: string): Promise<void>;
  readText(): Promise<string>;
}

export interface LocationApi {
  getCurrentPosition(options?: LocationOptions): Promise<LocationPosition>;
}

export interface DisplayApi {
  requestWakeLock(): Promise<{ active: boolean }>;
  releaseWakeLock(): Promise<{ active: false }>;
}

export interface HapticsApi {
  trigger(kind?: HapticKind): Promise<void>;
}

const MAX_CLIPBOARD_BYTES = 65536;
const MIN_TIMEOUT_MS = 1000;
const MAX_TIMEOUT_MS = 15000;
const HAPTIC_KINDS: readonly HapticKind[] = [
  "light",
  "medium",
  "heavy",
  "success",
  "warning",
  "error",
];

function validationError(message: string): DaydreamError {
  return new DaydreamError("VALIDATION_FAILED", message, { status: 400 });
}

function requirePrecision(value: unknown): LocationPermissionLevel {
  if (value !== "coarse" && value !== "precise") {
    throw validationError("Invalid location accuracy");
  }
  return value;
}

function normalizePosition(raw: unknown): LocationPosition {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw validationError("Invalid location response");
  }
  const record = raw as Record<string, unknown>;
  const latitude = record.latitude;
  const longitude = record.longitude;
  const accuracyMeters = record.accuracyMeters;
  const precision = record.precision;
  const timestamp = record.timestamp;
  if (
    typeof latitude !== "number" ||
    typeof longitude !== "number" ||
    typeof accuracyMeters !== "number" ||
    (precision !== "coarse" && precision !== "precise") ||
    typeof timestamp !== "number"
  ) {
    throw validationError("Invalid location response");
  }
  return {
    latitude,
    longitude,
    accuracyMeters,
    precision: precision as LocationPermissionLevel,
    timestamp,
  };
}

/** Clipboard integration helpers. */
export const clipboard: ClipboardApi = {
  async writeText(text: string): Promise<void> {
    if (typeof text !== "string") {
      throw validationError("Invalid clipboard text");
    }
    if (new TextEncoder().encode(text).byteLength > MAX_CLIPBOARD_BYTES) {
      throw validationError("Clipboard text exceeds the size limit");
    }
    await rpc<unknown>("host.clipboardWrite", { text });
  },

  async readText(): Promise<string> {
    const response = await rpc<{ text?: unknown }>("clipboard.read", {});
    return response && typeof response.text === "string" ? response.text : "";
  },
};

/** One-shot location lookup helpers. */
export const location: LocationApi = {
  async getCurrentPosition(options: LocationOptions = {}): Promise<LocationPosition> {
    if (!options || typeof options !== "object" || Array.isArray(options)) {
      throw validationError("Invalid location options");
    }
    const record = options as unknown as Record<string, unknown>;
    const desiredAccuracy =
      record.desiredAccuracy === undefined ? "coarse" : requirePrecision(record.desiredAccuracy);
    let timeoutMs = 10000;
    if (record.timeoutMs !== undefined) {
      if (
        typeof record.timeoutMs !== "number" ||
        !Number.isInteger(record.timeoutMs) ||
        record.timeoutMs < MIN_TIMEOUT_MS ||
        record.timeoutMs > MAX_TIMEOUT_MS
      ) {
        throw validationError("Invalid location timeout");
      }
      timeoutMs = record.timeoutMs;
    }
    return normalizePosition(
      await rpc<unknown>("location.getCurrentPosition", { desiredAccuracy, timeoutMs }),
    );
  },
};

/** Display wake lock helpers. */
export const display: DisplayApi = {
  async requestWakeLock(): Promise<{ active: boolean }> {
    const response = await rpc<{ active?: unknown }>("display.requestWakeLock", {});
    return { active: response?.active === true };
  },

  async releaseWakeLock(): Promise<{ active: false }> {
    await rpc<unknown>("display.releaseWakeLock", {});
    return { active: false };
  },
};

/** Haptic feedback helpers. */
export const haptics: HapticsApi = {
  async trigger(kind: HapticKind = "light"): Promise<void> {
    if (typeof kind !== "string" || !HAPTIC_KINDS.includes(kind as HapticKind)) {
      throw validationError("Invalid haptic kind");
    }
    await rpc<unknown>("haptics.trigger", { kind });
  },
};
