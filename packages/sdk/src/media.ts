import { DaydreamError } from "./errors.js";
import {
  type MediaAudioFrameEvent,
  type MediaStreamKind,
  type MediaStreamStateEvent,
  type MediaVideoFrameEvent,
  onMediaAudioFrame,
  onMediaStreamState,
  onMediaVideoFrame,
  rpc,
} from "./runtime.js";

export interface CapturePhotoOptions {
  facingMode?: "user" | "environment";
  maxDimension?: number;
  quality?: number;
  mimeType?: "image/webp" | "image/jpeg";
}

export interface CapturedPhoto {
  handleId: string;
  width: number;
  height: number;
  sizeBytes: number;
  mimeType: string;
}

export interface RecordAudioClipOptions {
  maxDurationSec?: number;
}

export interface RecordedAudioClip {
  handleId: string;
  durationMs: number;
  sizeBytes: number;
  mimeType: string;
}

export interface CaptureScreenOptions {
  maxWidth?: number;
  maxFps?: number;
}

export interface MicrophoneStreamOptions {
  sampleRate?: 8000 | 16000 | 24000 | 48000;
}

export interface CameraStreamOptions {
  facingMode?: "user" | "environment";
  maxWidth?: number;
  maxHeight?: number;
  maxFps?: number;
}

export type MediaStreamState = "active" | "suspended" | "ended" | "revoked";

export interface MicrophoneStreamHandle {
  readonly streamId: string;
  readonly sampleRate: number;
  readonly state: MediaStreamState;
  onAudioFrame(cb: (frame: MediaAudioFrameEvent) => void): () => void;
  onStateChange(cb: (event: MediaStreamStateEvent) => void): () => void;
  close(): Promise<void>;
}

export interface CameraStreamHandle {
  readonly streamId: string;
  readonly width: number;
  readonly height: number;
  readonly state: MediaStreamState;
  onVideoFrame(cb: (frame: MediaVideoFrameEvent) => void): () => void;
  onStateChange(cb: (event: MediaStreamStateEvent) => void): () => void;
  close(): Promise<void>;
}

export interface ScreenStreamHandle {
  readonly streamId: string;
  readonly width: number;
  readonly height: number;
  readonly state: MediaStreamState;
  onVideoFrame(cb: (frame: MediaVideoFrameEvent) => void): () => void;
  onStateChange(cb: (event: MediaStreamStateEvent) => void): () => void;
  close(): Promise<void>;
}

export interface MediaApi {
  capturePhoto(options?: CapturePhotoOptions): Promise<CapturedPhoto>;
  recordAudioClip(options?: RecordAudioClipOptions): Promise<RecordedAudioClip>;
  captureScreen(options?: CaptureScreenOptions): Promise<ScreenStreamHandle>;
  openMicrophone(options?: MicrophoneStreamOptions): Promise<MicrophoneStreamHandle>;
  openCamera(options?: CameraStreamOptions): Promise<CameraStreamHandle>;
}

const FACING_MODES: readonly ("user" | "environment")[] = ["user", "environment"];
const PHOTO_MIME_TYPES: readonly ("image/webp" | "image/jpeg")[] = ["image/webp", "image/jpeg"];
const SAMPLE_RATES = [8000, 16000, 24000, 48000] as const;
const STREAM_KINDS: readonly MediaStreamKind[] = ["microphone", "camera", "screen"];

function validationError(message: string): DaydreamError {
  return new DaydreamError("VALIDATION_FAILED", message, { status: 400 });
}

function requireOptionsRecord(value: unknown, message: string): Record<string, unknown> {
  if (value === undefined) return {};
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw validationError(message);
  }
  return value as Record<string, unknown>;
}

function requireInteger(value: unknown, min: number, max: number, message: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    throw validationError(message);
  }
  return value;
}

function requireFacingMode(
  value: unknown,
  fallback: "user" | "environment",
): "user" | "environment" {
  if (value === undefined) return fallback;
  if (typeof value === "string" && FACING_MODES.includes(value as "user" | "environment")) {
    return value as "user" | "environment";
  }
  throw validationError("Invalid camera facing mode");
}

function requireStreamKind(value: unknown): MediaStreamKind {
  if (typeof value === "string" && STREAM_KINDS.includes(value as MediaStreamKind)) {
    return value as MediaStreamKind;
  }
  return "camera";
}

interface StreamChannel<FrameEvent> {
  streamId: string;
  kind: MediaStreamKind;
  width: number;
  height: number;
  sampleRate: number;
  getState(): MediaStreamState;
  onFrame(cb: (frame: FrameEvent) => void): () => void;
  onStateChange(cb: (event: MediaStreamStateEvent) => void): () => void;
  close(): Promise<void>;
}

function createStreamChannel<FrameEvent>(
  streamId: string,
  kind: MediaStreamKind,
  dimensions: { width?: number; height?: number; sampleRate?: number },
  subscribeFrame: (streamId: string, listener: (event: FrameEvent) => void) => () => void,
): StreamChannel<FrameEvent> {
  let currentState: MediaStreamState = "active";
  let closed = false;
  const frameListeners = new Set<(frame: FrameEvent) => void>();
  const stateListeners = new Set<(event: MediaStreamStateEvent) => void>();

  const notifyState = (event: MediaStreamStateEvent): void => {
    for (const listener of Array.from(stateListeners)) {
      try {
        listener(event);
      } catch {
        // A broken listener must not block other subscribers.
      }
    }
  };

  const detachState = onMediaStreamState(streamId, (event) => {
    currentState = event.state;
    notifyState(event);
  });

  const detachFrame = subscribeFrame(streamId, (event) => {
    if (currentState === "ended" || currentState === "revoked") return;
    for (const listener of Array.from(frameListeners)) {
      try {
        listener(event);
      } catch {
        // A broken listener must not block other subscribers.
      }
    }
  });

  const cleanup = (): void => {
    detachState();
    detachFrame();
  };

  let closePromise: Promise<void> | null = null;
  const close = (): Promise<void> => {
    if (closed) return closePromise ?? Promise.resolve();
    closed = true;
    closePromise = (async () => {
      try {
        await rpc<unknown>("media.closeStream", { streamId });
      } finally {
        cleanup();
        if (currentState !== "ended") {
          currentState = "ended";
          notifyState({
            type: "mediaStreamState",
            streamId,
            kind,
            state: "ended",
          });
        }
        frameListeners.clear();
        stateListeners.clear();
      }
    })();
    return closePromise;
  };

  return {
    streamId,
    kind,
    width: dimensions.width ?? 0,
    height: dimensions.height ?? 0,
    sampleRate: dimensions.sampleRate ?? 16000,
    getState: () => currentState,
    onFrame(cb) {
      if (typeof cb !== "function") throw validationError("A frame listener is required");
      frameListeners.add(cb);
      return () => {
        frameListeners.delete(cb);
      };
    },
    onStateChange(cb) {
      if (typeof cb !== "function") throw validationError("A state listener is required");
      stateListeners.add(cb);
      return () => {
        stateListeners.delete(cb);
      };
    },
    close,
  };
}

function createVideoHandle(
  streamId: string,
  kind: MediaStreamKind,
  width: number,
  height: number,
): CameraStreamHandle & ScreenStreamHandle {
  const channel = createStreamChannel<MediaVideoFrameEvent>(
    streamId,
    kind,
    { width, height },
    onMediaVideoFrame,
  );
  return {
    streamId,
    width,
    height,
    get state(): MediaStreamState {
      return channel.getState();
    },
    onVideoFrame: channel.onFrame,
    onStateChange: channel.onStateChange,
    close: channel.close,
  };
}

function createMicrophoneHandle(streamId: string, sampleRate: number): MicrophoneStreamHandle {
  const channel = createStreamChannel<MediaAudioFrameEvent>(
    streamId,
    "microphone",
    { sampleRate },
    onMediaAudioFrame,
  );
  return {
    streamId,
    sampleRate,
    get state(): MediaStreamState {
      return channel.getState();
    },
    onAudioFrame: channel.onFrame,
    onStateChange: channel.onStateChange,
    close: channel.close,
  };
}

function requireStreamId(value: unknown): string {
  if (typeof value !== "string" || value.length === 0) {
    throw validationError("Invalid media stream response");
  }
  return value;
}

/** Camera, microphone, screen capture and clipboard-adjacent media helpers. */
export const media: MediaApi = {
  async capturePhoto(options: CapturePhotoOptions = {}): Promise<CapturedPhoto> {
    const parsed = requireOptionsRecord(options, "Invalid photo options");
    const facingMode = requireFacingMode(parsed.facingMode, "user");
    const maxDimension =
      parsed.maxDimension === undefined
        ? 1280
        : requireInteger(parsed.maxDimension, 320, 2560, "Invalid photo maxDimension");
    let quality = 0.86;
    const qualityInput = parsed.quality;
    if (qualityInput !== undefined) {
      if (
        typeof qualityInput !== "number" ||
        !Number.isFinite(qualityInput) ||
        qualityInput < 0.5 ||
        qualityInput > 0.95
      ) {
        throw validationError("Invalid photo quality");
      }
      quality = qualityInput;
    }
    let mimeType: "image/webp" | "image/jpeg" = "image/webp";
    if (parsed.mimeType !== undefined) {
      if (
        typeof parsed.mimeType !== "string" ||
        !PHOTO_MIME_TYPES.includes(parsed.mimeType as "image/webp" | "image/jpeg")
      ) {
        throw validationError("Invalid photo mimeType");
      }
      mimeType = parsed.mimeType as "image/webp" | "image/jpeg";
    }
    const response = await rpc<CapturedPhoto>("media.capturePhoto", {
      facingMode,
      maxDimension,
      quality,
      mimeType,
    });
    if (!response || typeof response !== "object" || typeof response.handleId !== "string") {
      throw validationError("Invalid photo response");
    }
    return {
      handleId: response.handleId,
      width: typeof response.width === "number" ? response.width : maxDimension,
      height:
        typeof response.height === "number"
          ? response.height
          : Math.max(1, Math.round(maxDimension * 0.75)),
      sizeBytes: typeof response.sizeBytes === "number" ? response.sizeBytes : 0,
      mimeType: typeof response.mimeType === "string" ? response.mimeType : mimeType,
    };
  },

  async recordAudioClip(options: RecordAudioClipOptions = {}): Promise<RecordedAudioClip> {
    const parsed = requireOptionsRecord(options, "Invalid audio clip options");
    const maxDurationSec =
      parsed.maxDurationSec === undefined
        ? 30
        : requireInteger(parsed.maxDurationSec, 5, 120, "Invalid audio clip duration");
    const response = await rpc<RecordedAudioClip>("media.recordAudioClip", { maxDurationSec });
    if (!response || typeof response !== "object" || typeof response.handleId !== "string") {
      throw validationError("Invalid audio clip response");
    }
    return {
      handleId: response.handleId,
      durationMs: typeof response.durationMs === "number" ? response.durationMs : 0,
      sizeBytes: typeof response.sizeBytes === "number" ? response.sizeBytes : 0,
      mimeType: typeof response.mimeType === "string" ? response.mimeType : "audio/webm",
    };
  },

  async captureScreen(options: CaptureScreenOptions = {}): Promise<ScreenStreamHandle> {
    const parsed = requireOptionsRecord(options, "Invalid screen capture options");
    const maxWidth =
      parsed.maxWidth === undefined
        ? 1280
        : requireInteger(parsed.maxWidth, 640, 1920, "Invalid screen capture width");
    const maxFps =
      parsed.maxFps === undefined
        ? 5
        : requireInteger(parsed.maxFps, 1, 15, "Invalid screen capture fps");
    const response = await rpc<{ streamId: string; width: number; height: number }>(
      "media.captureScreen",
      { maxWidth, maxFps },
    );
    if (!response || typeof response !== "object") {
      throw validationError("Invalid screen capture response");
    }
    const streamId = requireStreamId(response.streamId);
    const width =
      typeof response.width === "number" && response.width > 0 ? response.width : maxWidth;
    const height =
      typeof response.height === "number" && response.height > 0
        ? response.height
        : Math.max(1, Math.round(maxWidth * (9 / 16)));
    return createVideoHandle(streamId, "screen", width, height);
  },

  async openMicrophone(options: MicrophoneStreamOptions = {}): Promise<MicrophoneStreamHandle> {
    const parsed = requireOptionsRecord(options, "Invalid microphone options");
    const args: Record<string, unknown> = { kind: "microphone" };
    let requestedRate: number | undefined;
    const sampleRateInput = parsed.sampleRate;
    if (sampleRateInput !== undefined) {
      if (
        typeof sampleRateInput !== "number" ||
        !SAMPLE_RATES.includes(sampleRateInput as (typeof SAMPLE_RATES)[number])
      ) {
        throw validationError("Invalid microphone sample rate");
      }
      requestedRate = sampleRateInput;
      args.sampleRate = sampleRateInput;
    }
    const response = await rpc<{
      streamId: string;
      kind?: string;
      sampleRate?: number;
    }>("media.openStream", args);
    if (!response || typeof response !== "object") {
      throw validationError("Invalid microphone stream response");
    }
    const streamId = requireStreamId(response.streamId);
    const sampleRate =
      typeof response.sampleRate === "number" && response.sampleRate > 0
        ? response.sampleRate
        : (requestedRate ?? 16000);
    return createMicrophoneHandle(streamId, sampleRate);
  },

  async openCamera(options: CameraStreamOptions = {}): Promise<CameraStreamHandle> {
    const parsed = requireOptionsRecord(options, "Invalid camera options");
    const args: Record<string, unknown> = { kind: "camera" };
    if (parsed.facingMode !== undefined) {
      args.facingMode = requireFacingMode(parsed.facingMode, "user");
    }
    if (parsed.maxWidth !== undefined) {
      args.maxWidth = requireInteger(parsed.maxWidth, 160, 1280, "Invalid camera maxWidth");
    }
    if (parsed.maxHeight !== undefined) {
      args.maxHeight = requireInteger(parsed.maxHeight, 120, 720, "Invalid camera maxHeight");
    }
    if (parsed.maxFps !== undefined) {
      args.maxFps = requireInteger(parsed.maxFps, 1, 30, "Invalid camera maxFps");
    }
    const response = await rpc<{
      streamId: string;
      kind?: string;
      width?: number;
      height?: number;
    }>("media.openStream", args);
    if (!response || typeof response !== "object") {
      throw validationError("Invalid camera stream response");
    }
    const streamId = requireStreamId(response.streamId);
    const width =
      typeof response.width === "number" && response.width > 0
        ? response.width
        : typeof args.maxWidth === "number"
          ? args.maxWidth
          : 640;
    const height =
      typeof response.height === "number" && response.height > 0
        ? response.height
        : typeof args.maxHeight === "number"
          ? args.maxHeight
          : 480;
    return createVideoHandle(streamId, "camera", width, height);
  },
};

export { requireStreamKind };
