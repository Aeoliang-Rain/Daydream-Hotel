import type {
  LocationPermissionLevel,
  PermissionGrantState,
  PermissionId,
  PermissionState,
  PermissionStatusDto,
} from "@daydream/contracts";
import { DaydreamError } from "./errors.js";
import { type PermissionChangedEvent, onPermissionChanged, rpc } from "./runtime.js";

export type {
  LocationPermissionLevel,
  PermissionGrantState,
  PermissionId,
  PermissionState,
  PermissionStatusDto,
};

export interface PermissionRequestOptions {
  desiredPrecision?: LocationPermissionLevel;
}

export type PermissionChangeHandler = (event: PermissionChangedEvent) => void;

export const PERMISSION_IDS: readonly PermissionId[] = [
  "members",
  "kv.storage",
  "collections",
  "files.upload",
  "social.announce",
  "display.wakeLock",
  "device.haptics",
  "audio.playback",
  "audio.background",
  "clipboard.write",
  "clipboard.read",
  "media.microphone",
  "media.camera",
  "storage.vault",
  "notifications",
  "location",
  "net.egress",
  "compute.commands",
];

const PERMISSION_ID_SET = new Set<string>(PERMISSION_IDS);
const LOCATION_PRECISIONS: readonly LocationPermissionLevel[] = ["coarse", "precise"];

function validationError(message: string): DaydreamError {
  return new DaydreamError("VALIDATION_FAILED", message, { status: 400 });
}

function requirePermissionId(value: unknown): PermissionId {
  if (typeof value !== "string" || !PERMISSION_ID_SET.has(value)) {
    throw validationError("Invalid permission id");
  }
  return value as PermissionId;
}

function requirePrecision(value: unknown): LocationPermissionLevel {
  if (value !== "coarse" && value !== "precise") {
    throw validationError("Invalid location precision");
  }
  return value;
}

function isPrecision(value: unknown): value is LocationPermissionLevel {
  return (
    typeof value === "string" && LOCATION_PRECISIONS.includes(value as LocationPermissionLevel)
  );
}

export interface PermissionsApi {
  query(permission: PermissionId): Promise<PermissionStatusDto>;
  queryAll(): Promise<PermissionStatusDto[]>;
  request(
    permission: PermissionId,
    options?: PermissionRequestOptions,
  ): Promise<PermissionStatusDto>;
  openSettings(permission?: PermissionId): Promise<void>;
  onChange(listener: PermissionChangeHandler): () => void;
  onPermissionChange(
    permission: PermissionId,
    listener: (status: PermissionStatusDto, epoch: number) => void,
  ): () => void;
}

/** Three-tier permission ledger helpers. */
export const permissions: PermissionsApi = {
  async query(permission: PermissionId): Promise<PermissionStatusDto> {
    const id = requirePermissionId(permission);
    return rpc<PermissionStatusDto>("permissions.query", { permission: id });
  },

  async queryAll(): Promise<PermissionStatusDto[]> {
    const result = await rpc<PermissionStatusDto[]>("permissions.queryAll", {});
    return Array.isArray(result) ? result : [];
  },

  async request(
    permission: PermissionId,
    options?: PermissionRequestOptions,
  ): Promise<PermissionStatusDto> {
    const id = requirePermissionId(permission);
    if (
      options !== undefined &&
      (!options || typeof options !== "object" || Array.isArray(options))
    ) {
      throw validationError("Invalid permission request options");
    }
    const args: Record<string, unknown> = { permission: id };
    if (options?.desiredPrecision !== undefined) {
      args.desiredPrecision = requirePrecision(options.desiredPrecision);
    }
    return rpc<PermissionStatusDto>("permissions.request", args);
  },

  async openSettings(permission?: PermissionId): Promise<void> {
    let args: Record<string, unknown> = {};
    if (permission !== undefined) {
      args = { permission: requirePermissionId(permission) };
    }
    await rpc<unknown>("permissions.openSettings", args);
  },

  onChange(listener: PermissionChangeHandler): () => void {
    if (typeof listener !== "function") {
      throw validationError("A permission change listener is required");
    }
    return onPermissionChanged(listener);
  },

  onPermissionChange(
    permission: PermissionId,
    listener: (status: PermissionStatusDto, epoch: number) => void,
  ): () => void {
    const id = requirePermissionId(permission);
    if (typeof listener !== "function") {
      throw validationError("A permission change listener is required");
    }
    return onPermissionChanged((event) => {
      if (event.permission === id) {
        listener(event.status, event.epoch);
      }
    });
  },
};

export { isPrecision as isLocationPrecision };
