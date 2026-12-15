import { DaydreamError } from "./errors.js";
import {
  type AudioControlEvent,
  type BackgroundAudioStateEvent,
  onAudioControl,
  onBackgroundAudioState,
  rpc,
} from "./runtime.js";

const AUDIO_KEYS = { bg: "background" as const };

export const ALLOWED_AUDIO_MIMES = [
  "audio/mpeg",
  "audio/ogg",
  "audio/wav",
  "audio/webm",
  "audio/mp4",
  "audio/aac",
] as const;

export type AudioMimeType = (typeof ALLOWED_AUDIO_MIMES)[number];

export interface ForegroundAudioState {
  muted: boolean;
  allowed: boolean;
}

export type BackgroundAudioSource =
  | {
      sourceType: "handle";
      handleId: string;
      title: string;
      subtitle?: string;
      autoplay?: boolean;
      loop?: boolean;
    }
  | {
      sourceType: "blob";
      blob: Blob;
      mimeType: AudioMimeType;
      title: string;
      subtitle?: string;
      autoplay?: boolean;
      loop?: boolean;
    };

export interface BackgroundAudioStatus {
  active: boolean;
  playing: boolean;
  durationSec: number;
  positionSec: number;
  title: string | null;
  subtitle: string | null;
}

export interface BackgroundAudioSetSourceResult {
  playing: boolean;
  durationSec: number;
  positionSec: number;
  title: string;
}

export interface BackgroundAudioControlResult {
  playing: boolean;
  durationSec: number;
  positionSec: number;
  active: boolean;
}

export interface BackgroundAudioApi {
  setSource(source: BackgroundAudioSource): Promise<BackgroundAudioSetSourceResult>;
  play(): Promise<BackgroundAudioControlResult>;
  pause(): Promise<BackgroundAudioControlResult>;
  stop(): Promise<BackgroundAudioControlResult>;
  seek(positionSec: number): Promise<BackgroundAudioControlResult>;
  getStatus(): Promise<BackgroundAudioStatus>;
  onStateChange(listener: (event: BackgroundAudioStateEvent) => void): () => void;
}

export interface AudioApi {
  readonly background: BackgroundAudioApi;
  readonly backgroundPlayback: BackgroundAudioApi;
  reportPlaybackState(playing: boolean, title?: string): Promise<ForegroundAudioState>;
  onControl(listener: (event: AudioControlEvent) => void): () => void;
}

const MAX_AUDIO_BYTES = 16 * 1048576;
const MAX_POSITION_SEC = 86400;
const DISPLAY_EMOJI_PATTERN =
  /[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}]|\u20e3|\ufe0f/u;
const CONTROL_CHARACTER_PATTERN = /[\p{Cc}]/u;
const UUID_PATTERN =
  /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

function validationError(message: string): DaydreamError {
  return new DaydreamError("VALIDATION_FAILED", message, { status: 400 });
}

function requireDisplayText(value: unknown, maxLength: number, label: string): string {
  if (typeof value !== "string") {
    throw validationError(`Invalid audio ${label}`);
  }
  if (CONTROL_CHARACTER_PATTERN.test(value)) {
    throw validationError(`Invalid audio ${label}`);
  }
  const trimmed = value.trim();
  if (trimmed.length < 1 || trimmed.length > maxLength) {
    throw validationError(`Invalid audio ${label}`);
  }
  if (DISPLAY_EMOJI_PATTERN.test(trimmed)) {
    throw validationError(`Invalid audio ${label}`);
  }
  return trimmed;
}

function requireBooleanOption(value: unknown, fallback: boolean, label: string): boolean {
  if (value === undefined) return fallback;
  if (typeof value !== "boolean") {
    throw validationError(`Invalid audio ${label}`);
  }
  return value;
}

function isAudioMimeType(value: unknown): value is AudioMimeType {
  return typeof value === "string" && ALLOWED_AUDIO_MIMES.includes(value as AudioMimeType);
}

function normalizePlaybackResult(raw: unknown): ForegroundAudioState {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw validationError("Invalid audio playback response");
  }
  const record = raw as Record<string, unknown>;
  return {
    muted: record.muted === true,
    allowed: record.allowed !== false,
  };
}

function normalizeBackgroundControlResult(raw: unknown): BackgroundAudioControlResult {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw validationError("Invalid background audio response");
  }
  const record = raw as Record<string, unknown>;
  return {
    playing: record.playing === true,
    durationSec:
      typeof record.durationSec === "number" && Number.isFinite(record.durationSec)
        ? record.durationSec
        : 0,
    positionSec:
      typeof record.positionSec === "number" && Number.isFinite(record.positionSec)
        ? record.positionSec
        : 0,
    active: record.active === true,
  };
}

function normalizeBackgroundStatus(raw: unknown): BackgroundAudioStatus {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw validationError("Invalid background audio status response");
  }
  const record = raw as Record<string, unknown>;
  return {
    active: record.active === true,
    playing: record.playing === true,
    durationSec:
      typeof record.durationSec === "number" && Number.isFinite(record.durationSec)
        ? record.durationSec
        : 0,
    positionSec:
      typeof record.positionSec === "number" && Number.isFinite(record.positionSec)
        ? record.positionSec
        : 0,
    title: typeof record.title === "string" ? record.title : null,
    subtitle: typeof record.subtitle === "string" ? record.subtitle : null,
  };
}

function buildSourceArgs(source: BackgroundAudioSource): Record<string, unknown> {
  if (!source || typeof source !== "object" || Array.isArray(source)) {
    throw validationError("Invalid background audio source");
  }
  if (typeof (source as unknown) === "string") {
    throw validationError("Raw audio URLs are not allowed");
  }
  const record = source as unknown as Record<string, unknown>;
  const title = requireDisplayText(record.title, 80, "title");
  const subtitle =
    record.subtitle === undefined
      ? undefined
      : requireDisplayText(record.subtitle, 120, "subtitle");
  const autoplay = requireBooleanOption(record.autoplay, true, "autoplay");
  const loop = requireBooleanOption(record.loop, false, "loop");
  const sourceType = record.sourceType;
  if (sourceType === "handle") {
    const handleId = record.handleId;
    if (typeof handleId !== "string" || !UUID_PATTERN.test(handleId)) {
      throw validationError("Invalid background audio handle");
    }
    const args: Record<string, unknown> = {
      sourceType: "handle",
      handleId,
      title,
      autoplay,
      loop,
    };
    if (subtitle !== undefined) args.subtitle = subtitle;
    return args;
  }
  if (sourceType === "blob") {
    const rawBlob = record.blob;
    if (typeof Blob === "undefined" || !(rawBlob instanceof Blob)) {
      throw validationError("Invalid background audio blob");
    }
    const blob = rawBlob as Blob;
    if (blob.size <= 0 || blob.size > MAX_AUDIO_BYTES) {
      throw validationError("Background audio blob exceeds the size limit");
    }
    const mimeType = record.mimeType;
    if (!isAudioMimeType(mimeType)) {
      throw validationError("Invalid background audio mimeType");
    }
    const args: Record<string, unknown> = {
      sourceType: "blob",
      blob,
      mimeType,
      title,
      autoplay,
      loop,
    };
    if (subtitle !== undefined) args.subtitle = subtitle;
    return args;
  }
  throw validationError("Invalid background audio source type");
}

const backgroundAudioApi: BackgroundAudioApi = {
  async setSource(source: BackgroundAudioSource): Promise<BackgroundAudioSetSourceResult> {
    if (typeof (source as unknown) === "string") {
      throw validationError("Raw audio URLs are not allowed");
    }
    const args = buildSourceArgs(source);
    const response = await rpc<unknown>("audio.backgroundSetSource", args);
    if (!response || typeof response !== "object" || Array.isArray(response)) {
      throw validationError("Invalid background audio source response");
    }
    const record = response as Record<string, unknown>;
    return {
      playing: record.playing === true,
      durationSec:
        typeof record.durationSec === "number" && Number.isFinite(record.durationSec)
          ? record.durationSec
          : 0,
      positionSec:
        typeof record.positionSec === "number" && Number.isFinite(record.positionSec)
          ? record.positionSec
          : 0,
      title: typeof record.title === "string" ? record.title : String(args.title ?? ""),
    };
  },

  async play(): Promise<BackgroundAudioControlResult> {
    return normalizeBackgroundControlResult(
      await rpc<unknown>("audio.backgroundControl", { action: "play" }),
    );
  },

  async pause(): Promise<BackgroundAudioControlResult> {
    return normalizeBackgroundControlResult(
      await rpc<unknown>("audio.backgroundControl", { action: "pause" }),
    );
  },

  async stop(): Promise<BackgroundAudioControlResult> {
    return normalizeBackgroundControlResult(
      await rpc<unknown>("audio.backgroundControl", { action: "stop" }),
    );
  },

  async seek(positionSec: number): Promise<BackgroundAudioControlResult> {
    if (
      typeof positionSec !== "number" ||
      !Number.isFinite(positionSec) ||
      positionSec < 0 ||
      positionSec > MAX_POSITION_SEC
    ) {
      throw validationError("Invalid background audio position");
    }
    return normalizeBackgroundControlResult(
      await rpc<unknown>("audio.backgroundControl", { action: "seek", positionSec }),
    );
  },

  async getStatus(): Promise<BackgroundAudioStatus> {
    return normalizeBackgroundStatus(await rpc<unknown>("audio.backgroundStatus", {}));
  },

  onStateChange(listener: (event: BackgroundAudioStateEvent) => void): () => void {
    if (typeof listener !== "function") {
      throw validationError("A background audio listener is required");
    }
    return onBackgroundAudioState(listener);
  },
};

/** Foreground and background audio coordination helpers. */
export const audio: AudioApi = {
  reportPlaybackState: async (playing: boolean, title?: string): Promise<ForegroundAudioState> => {
    if (typeof playing !== "boolean") {
      throw validationError("Invalid audio playing state");
    }
    const args: Record<string, unknown> = { playing };
    if (title !== undefined) {
      if (typeof title !== "string" || title.length > 80) {
        throw validationError("Invalid audio title");
      }
      args.title = title;
    }
    return normalizePlaybackResult(await rpc<unknown>("audio.setState", args));
  },

  onControl(listener: (event: AudioControlEvent) => void): () => void {
    if (typeof listener !== "function") {
      throw validationError("An audio control listener is required");
    }
    return onAudioControl(listener);
  },

  [AUDIO_KEYS.bg]: backgroundAudioApi,
  backgroundPlayback: backgroundAudioApi,
};
