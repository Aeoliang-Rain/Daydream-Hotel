import { subscribePermissionChanges } from "./PermissionLedger.js";

export const MAX_MEDIA_AUDIO_FRAME_BYTES = 16384;
export const MAX_MEDIA_VIDEO_FRAME_BYTES = 262144;
export const MAX_MEDIA_IN_FLIGHT_FRAMES = 2;
export const MAX_MEDIA_STREAMS_PER_KIND = 1;
export const MAX_MEDIA_STREAMS_TOTAL = 3;
export const MEDIA_SAMPLE_RATES = [8000, 16000, 24000, 48000] as const;
export type MediaSampleRate = (typeof MEDIA_SAMPLE_RATES)[number];

export interface MediaIndicators {
  micActive: boolean;
  cameraActive: boolean;
  screenActive: boolean;
}

export interface MediaBrokerOptions {
  userId?: string;
  appKey?: string;
  postControl?: (message: Record<string, unknown>) => void;
  postToGuest?: (message: Record<string, unknown>) => void;
  onIndicatorsChange?: (indicators: MediaIndicators) => void;
  isPermissionGranted?: (
    permission: "media.microphone" | "media.camera",
  ) => boolean | Promise<boolean>;
}

export interface OpenStreamArgs {
  kind: "microphone" | "camera";
  sampleRate?: MediaSampleRate;
  facingMode?: "user" | "environment";
  maxWidth?: number;
  maxHeight?: number;
  maxFps?: number;
}

export interface CaptureScreenArgs {
  maxWidth?: number;
  maxFps?: number;
}

export interface OpenStreamResult {
  streamId: string;
  kind: "microphone" | "camera";
  sampleRate?: number;
  width?: number;
  height?: number;
}

export interface CaptureScreenResult {
  streamId: string;
  width: number;
  height: number;
}

type MediaKind = "microphone" | "camera" | "screen";
type StreamState = "active" | "suspended" | "ended" | "revoked";

interface CodedError extends Error {
  code?: string;
  status?: number;
  retryable?: boolean;
  details?: Record<string, unknown>;
}

interface NormalizedOpenParams {
  kind: "microphone" | "camera";
  sampleRate?: MediaSampleRate;
  facingMode?: "user" | "environment";
  maxWidth?: number;
  maxHeight?: number;
  maxFps?: number;
}

interface NormalizedScreenParams {
  kind: "screen";
  maxWidth: number;
  maxFps: number;
}

type StreamParams = NormalizedOpenParams | NormalizedScreenParams;

interface MediaDevicesLike {
  getUserMedia?: (constraints: MediaStreamConstraints) => Promise<MediaStream>;
  getDisplayMedia?: (constraints: Record<string, unknown>) => Promise<MediaStream>;
}

type AudioContextLike = AudioContext & {
  createScriptProcessor?: (
    bufferSize?: number,
    numberOfInputChannels?: number,
    numberOfOutputChannels?: number,
  ) => ScriptProcessorNode;
};

interface StreamRecord {
  streamId: string;
  kind: MediaKind;
  state: StreamState;
  params: StreamParams;
  mediaStream: MediaStream | null;
  tracks: MediaStreamTrack[];
  audioContext: AudioContextLike | null;
  sourceNode: MediaStreamAudioSourceNode | null;
  processor: ScriptProcessorNode | null;
  gainNode: GainNode | null;
  analyser: AnalyserNode | null;
  audioTimer: ReturnType<typeof setInterval> | null;
  pendingSamples: Float32Array | null;
  pendingLength: number;
  frameSamples: number;
  sampleRate: number;
  videoElement: HTMLVideoElement | null;
  canvas: HTMLCanvasElement | null;
  canvasContext: CanvasRenderingContext2D | null;
  frameTimer: ReturnType<typeof setInterval> | null;
  frameEncoding: boolean;
  videoMimeType: "image/webp" | "image/jpeg";
  audioSeq: number;
  videoSeq: number;
  width?: number;
  height?: number;
  frameQueue: Array<Record<string, unknown>>;
  inFlight: number;
  pumping: boolean;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function codedError(
  code: string,
  message: string,
  options: { status?: number; retryable?: boolean } = {},
): CodedError {
  const error = Error(message) as CodedError;
  error.code = code;
  if (options.status !== undefined) error.status = options.status;
  if (options.retryable !== undefined) error.retryable = options.retryable;
  return error;
}

function validationError(message: string): CodedError {
  return codedError("VALIDATION_FAILED", message, { status: 400, retryable: false });
}

function hardwareUnavailable(message = "当前设备不支持所需媒体硬件"): CodedError {
  return codedError("MEDIA_HARDWARE_UNAVAILABLE", message, {
    status: 503,
    retryable: false,
  });
}

function permissionDeniedByUser(message = "用户已取消媒体选择"): CodedError {
  return codedError("PERMISSION_DENIED_BY_USER", message, {
    status: 403,
    retryable: false,
  });
}

function captureBusy(message = "当前同类或总媒体采集流已达并发上限"): CodedError {
  return codedError("CAPTURE_BUSY", message, {
    status: 409,
    retryable: false,
  });
}

function errorName(cause: unknown): string {
  if (cause instanceof Error && typeof cause.name === "string") return cause.name;
  if (isPlainRecord(cause) && typeof cause.name === "string") return cause.name;
  return "";
}

function mapMediaError(cause: unknown, kind: MediaKind): CodedError {
  const name = errorName(cause);
  if (kind === "screen") {
    if (name === "AbortError") return permissionDeniedByUser();
    const message = cause instanceof Error ? cause.message.toLowerCase() : "";
    if (
      name === "NotAllowedError" &&
      /(cancel|dismiss|denied by the user|user denied)/.test(message)
    ) {
      return permissionDeniedByUser();
    }
    return hardwareUnavailable();
  }
  return hardwareUnavailable();
}

function randomUuid(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(bytes);
  }
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function unrefTimer(timer: unknown): void {
  const candidate = timer as { unref?: () => void } | null;
  try {
    candidate?.unref?.();
  } catch {
    /* Browser timers have no unref. */
  }
}

function mediaDevicesValue(): MediaDevicesLike | null {
  if (typeof navigator === "undefined") return null;
  const devices = (navigator as unknown as { mediaDevices?: unknown }).mediaDevices;
  return devices && typeof devices === "object" ? (devices as MediaDevicesLike) : null;
}

function streamTracks(stream: MediaStream | null): MediaStreamTrack[] {
  if (!stream) return [];
  try {
    if (typeof stream.getTracks === "function") {
      const tracks = stream.getTracks();
      if (Array.isArray(tracks) && tracks.length > 0) return tracks.slice();
    }
  } catch {
    /* Fall back to typed track getters. */
  }
  const result: MediaStreamTrack[] = [];
  const append = (value: unknown) => {
    if (!Array.isArray(value)) return;
    for (const item of value) {
      if (item && typeof item === "object") result.push(item as MediaStreamTrack);
    }
  };
  try {
    if (typeof stream.getAudioTracks === "function") append(stream.getAudioTracks());
  } catch {
    /* Ignore missing getter support. */
  }
  try {
    if (typeof stream.getVideoTracks === "function") append(stream.getVideoTracks());
  } catch {
    /* Ignore missing getter support. */
  }
  try {
    append((stream as unknown as { tracks?: unknown }).tracks);
  } catch {
    /* Ignore missing fallback. */
  }
  return result;
}

function stopTracks(tracks: Iterable<MediaStreamTrack>): void {
  for (const track of tracks) {
    try {
      track.stop();
    } catch {
      /* Stopping an already ended track is harmless. */
    }
  }
}

function nextPowerOfTwo(value: number): number {
  let size = 32;
  while (size < value && size < 32768) size *= 2;
  return size;
}

async function readBlobBytes(blob: Blob): Promise<Uint8Array> {
  if (typeof blob.arrayBuffer === "function") {
    return new Uint8Array(await blob.arrayBuffer());
  }
  return new Promise<Uint8Array>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      resolve(
        reader.result instanceof ArrayBuffer ? new Uint8Array(reader.result) : new Uint8Array(0),
      );
    };
    reader.onerror = () => reject(reader.error ?? Error("BLOB_READ_FAILED"));
    reader.readAsArrayBuffer(blob);
  });
}

function audioContextConstructor():
  | (new (
      options?: AudioContextOptions,
    ) => AudioContextLike)
  | null {
  if (typeof AudioContext === "function") {
    return AudioContext as unknown as new (
      options?: AudioContextOptions,
    ) => AudioContextLike;
  }
  const candidate = (globalThis as unknown as { webkitAudioContext?: unknown }).webkitAudioContext;
  if (typeof candidate === "function") {
    return candidate as new (
      options?: AudioContextOptions,
    ) => AudioContextLike;
  }
  return null;
}

function validateOpenArgs(args: OpenStreamArgs): NormalizedOpenParams {
  if (!args || typeof args !== "object") throw validationError("媒体流参数无效");
  if (args.kind !== "microphone" && args.kind !== "camera") {
    throw validationError("媒体流类型无效");
  }
  if (
    args.sampleRate !== undefined &&
    !(MEDIA_SAMPLE_RATES as readonly number[]).includes(args.sampleRate)
  ) {
    throw validationError("采样率无效");
  }
  if (
    args.facingMode !== undefined &&
    args.facingMode !== "user" &&
    args.facingMode !== "environment"
  ) {
    throw validationError("摄像头方向无效");
  }
  if (
    args.maxWidth !== undefined &&
    (typeof args.maxWidth !== "number" ||
      !Number.isInteger(args.maxWidth) ||
      args.maxWidth < 160 ||
      args.maxWidth > 1280)
  ) {
    throw validationError("摄像头宽度上限无效");
  }
  if (
    args.maxHeight !== undefined &&
    (typeof args.maxHeight !== "number" ||
      !Number.isInteger(args.maxHeight) ||
      args.maxHeight < 120 ||
      args.maxHeight > 720)
  ) {
    throw validationError("摄像头高度上限无效");
  }
  if (
    args.maxFps !== undefined &&
    (typeof args.maxFps !== "number" ||
      !Number.isInteger(args.maxFps) ||
      args.maxFps < 1 ||
      args.maxFps > 30)
  ) {
    throw validationError("摄像头帧率上限无效");
  }
  return {
    kind: args.kind,
    ...(args.sampleRate !== undefined ? { sampleRate: args.sampleRate } : {}),
    ...(args.facingMode !== undefined ? { facingMode: args.facingMode } : {}),
    ...(args.maxWidth !== undefined ? { maxWidth: args.maxWidth } : {}),
    ...(args.maxHeight !== undefined ? { maxHeight: args.maxHeight } : {}),
    ...(args.maxFps !== undefined ? { maxFps: args.maxFps } : {}),
  };
}

function validateScreenArgs(args: CaptureScreenArgs): NormalizedScreenParams {
  const input = args ?? {};
  if (!input || typeof input !== "object") throw validationError("屏幕采集参数无效");
  const maxWidth = input.maxWidth ?? 1280;
  if (
    typeof maxWidth !== "number" ||
    !Number.isInteger(maxWidth) ||
    maxWidth < 640 ||
    maxWidth > 1920
  ) {
    throw validationError("屏幕采集宽度无效");
  }
  const maxFps = input.maxFps ?? 5;
  if (typeof maxFps !== "number" || !Number.isInteger(maxFps) || maxFps < 1 || maxFps > 15) {
    throw validationError("屏幕采集帧率无效");
  }
  return { kind: "screen", maxWidth, maxFps };
}

export class MediaBroker {
  private readonly options: MediaBrokerOptions;
  private readonly postControl: (message: Record<string, unknown>) => void;
  private readonly streams = new Map<string, StreamRecord>();
  private readonly pendingStreams = new Map<string, MediaKind>();
  private readonly kindRevokeEpoch: Record<MediaKind, number> = {
    microphone: 0,
    camera: 0,
    screen: 0,
  };
  private indicators: MediaIndicators = {
    micActive: false,
    cameraActive: false,
    screenActive: false,
  };
  private destroyed = false;
  private readonly visibilityHandler: () => void;
  private unsubscribePermission: (() => void) | null = null;

  constructor(options: MediaBrokerOptions = {}) {
    this.options = options;
    this.postControl = options.postControl ?? options.postToGuest ?? (() => {});
    this.visibilityHandler = () => {
      if (this.destroyed) return;
      if (typeof document === "undefined") return;
      if (document.visibilityState === "hidden") this.suspendAllForHidden();
      else void this.resumeSuspendedStreams();
    };
    // Bound once in the constructor so listeners can be removed on destroy.
    if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
      document.addEventListener("visibilitychange", this.visibilityHandler);
    }
    this.unsubscribePermission = subscribePermissionChanges((event) => {
      if (this.destroyed) return;
      if (options.userId !== undefined && event.userId !== options.userId) return;
      if (options.appKey !== undefined && event.appKey !== options.appKey) return;
      if (event.kind === "updated") {
        if (event.permission !== "media.microphone" && event.permission !== "media.camera") {
          return;
        }
        if (!event.status || event.status.granted) return;
        this.revokePermission(event.permission);
      } else if (event.kind === "reset" || event.kind === "sandbox_wiped") {
        this.revokeAll("permission_revoked");
      }
    });
  }

  private emit(message: Record<string, unknown>): void {
    try {
      this.postControl(message);
    } catch {
      /* The host frame may have torn down its port. */
    }
  }

  private emitStreamState(record: StreamRecord, state: StreamState, reason?: string): void {
    const message: Record<string, unknown> = {
      type: "mediaStreamState",
      streamId: record.streamId,
      kind: record.kind,
      state,
    };
    if (reason !== undefined && reason.length > 0) message.reason = reason.slice(0, 128);
    this.emit(message);
  }

  private computeIndicators(): MediaIndicators {
    let micActive = false;
    let cameraActive = false;
    let screenActive = false;
    for (const record of this.streams.values()) {
      if (record.state !== "active") continue;
      if (record.kind === "microphone") micActive = true;
      else if (record.kind === "camera") cameraActive = true;
      else if (record.kind === "screen") screenActive = true;
    }
    return { micActive, cameraActive, screenActive };
  }

  private updateIndicators(): void {
    const next = this.computeIndicators();
    if (
      next.micActive === this.indicators.micActive &&
      next.cameraActive === this.indicators.cameraActive &&
      next.screenActive === this.indicators.screenActive
    ) {
      return;
    }
    this.indicators = next;
    try {
      this.options.onIndicatorsChange?.({ ...next });
    } catch {
      /* Indicator subscribers must never break stream teardown. */
    }
  }

  getIndicators(): MediaIndicators {
    return { ...this.indicators };
  }

  handleVisibilityChange(): void {
    this.visibilityHandler();
  }

  resumeSuspended(): Promise<void> {
    return this.resumeSuspendedStreams();
  }

  private async requestUserMedia(
    kind: MediaKind,
    constraints: MediaStreamConstraints,
  ): Promise<MediaStream> {
    const devices = mediaDevicesValue();
    if (!devices || typeof devices.getUserMedia !== "function") {
      throw hardwareUnavailable();
    }
    try {
      const stream = await devices.getUserMedia(constraints);
      if (!stream || typeof stream !== "object") throw hardwareUnavailable();
      return stream;
    } catch (cause) {
      if (cause instanceof Error && (cause as CodedError).code) throw cause;
      throw mapMediaError(cause, kind);
    }
  }

  private async requestDisplayMedia(constraints: Record<string, unknown>): Promise<MediaStream> {
    const devices = mediaDevicesValue();
    if (!devices || typeof devices.getDisplayMedia !== "function") {
      throw hardwareUnavailable();
    }
    try {
      const stream = await devices.getDisplayMedia(constraints);
      if (!stream || typeof stream !== "object") throw hardwareUnavailable();
      return stream;
    } catch (cause) {
      if (cause instanceof Error && (cause as CodedError).code) throw cause;
      throw mapMediaError(cause, "screen");
    }
  }

  private stopRecordResources(record: StreamRecord): void {
    if (record.audioTimer !== null) {
      clearInterval(record.audioTimer);
      record.audioTimer = null;
    }
    if (record.frameTimer !== null) {
      clearInterval(record.frameTimer);
      record.frameTimer = null;
    }
    const tracks = new Set<MediaStreamTrack>();
    for (const track of record.tracks) tracks.add(track);
    if (tracks.size === 0 && record.mediaStream) {
      for (const track of streamTracks(record.mediaStream)) tracks.add(track);
    }
    stopTracks(tracks);
    record.tracks = [];
    if (record.processor) {
      try {
        record.processor.onaudioprocess = null;
      } catch {
        /* Ignore cleanup failures. */
      }
      try {
        record.processor.disconnect();
      } catch {
        /* Ignore cleanup failures. */
      }
      record.processor = null;
    }
    if (record.sourceNode) {
      try {
        record.sourceNode.disconnect();
      } catch {
        /* Ignore cleanup failures. */
      }
      record.sourceNode = null;
    }
    if (record.gainNode) {
      try {
        record.gainNode.disconnect();
      } catch {
        /* Ignore cleanup failures. */
      }
      record.gainNode = null;
    }
    if (record.analyser) {
      try {
        record.analyser.disconnect();
      } catch {
        /* Ignore cleanup failures. */
      }
      record.analyser = null;
    }
    if (record.audioContext) {
      try {
        const closing = record.audioContext.close?.();
        if (closing && typeof closing.catch === "function") void closing.catch(() => {});
      } catch {
        /* Ignore cleanup failures. */
      }
      record.audioContext = null;
    }
    if (record.videoElement) {
      try {
        record.videoElement.pause();
      } catch {
        /* Ignore cleanup failures. */
      }
      try {
        (record.videoElement as unknown as { srcObject: MediaStream | null }).srcObject = null;
      } catch {
        /* Ignore cleanup failures. */
      }
      record.videoElement = null;
    }
    record.mediaStream = null;
    record.pendingSamples = null;
    record.pendingLength = 0;
    record.frameQueue.length = 0;
    record.frameEncoding = false;
    record.canvas = null;
    record.canvasContext = null;
  }

  private enqueueFrame(record: StreamRecord, message: Record<string, unknown>): void {
    if (record.state !== "active") return;
    if (record.frameQueue.length >= MAX_MEDIA_IN_FLIGHT_FRAMES) {
      record.frameQueue.shift();
    }
    record.frameQueue.push(message);
    void this.pumpFrames(record);
  }

  private async pumpFrames(record: StreamRecord): Promise<void> {
    if (record.pumping) return;
    record.pumping = true;
    try {
      while (
        record.frameQueue.length > 0 &&
        record.inFlight < MAX_MEDIA_IN_FLIGHT_FRAMES &&
        record.state === "active"
      ) {
        const message = record.frameQueue.shift();
        if (!message) break;
        record.inFlight += 1;
        this.emit(message);
        await Promise.resolve();
        record.inFlight = Math.max(0, record.inFlight - 1);
      }
      if (record.state !== "active") record.frameQueue.length = 0;
    } finally {
      record.pumping = false;
      if (record.frameQueue.length > 0 && record.state === "active") {
        void this.pumpFrames(record);
      }
    }
  }

  private emitAudioFrame(record: StreamRecord, samples: Float32Array): void {
    if (record.state !== "active") return;
    const frame = new Float32Array(samples);
    if (frame.byteLength <= 0 || frame.byteLength > MAX_MEDIA_AUDIO_FRAME_BYTES) return;
    this.enqueueFrame(record, {
      type: "mediaAudioFrame",
      streamId: record.streamId,
      sampleRate: record.sampleRate,
      channels: 1,
      pcm: frame,
      seq: record.audioSeq,
    });
    record.audioSeq += 1;
  }

  private feedAudioSamples(record: StreamRecord, input: Float32Array): void {
    if (record.state !== "active") return;
    const frameSamples = record.frameSamples;
    if (frameSamples <= 0) return;
    let pending = record.pendingSamples;
    if (!pending || pending.length < frameSamples) {
      pending = new Float32Array(frameSamples);
      record.pendingSamples = pending;
      record.pendingLength = 0;
    }
    let length = record.pendingLength;
    for (let index = 0; index < input.length; index += 1) {
      pending[length] = input[index] ?? 0;
      length += 1;
      if (length === frameSamples) {
        const frame = pending.slice(0, frameSamples);
        length = 0;
        this.emitAudioFrame(record, frame);
      }
    }
    record.pendingLength = length;
  }

  private startAudioCapture(record: StreamRecord, stream: MediaStream): void {
    const Ctor = audioContextConstructor();
    if (!Ctor) throw hardwareUnavailable();
    let context: AudioContextLike | null = null;
    try {
      context = new Ctor({ sampleRate: record.sampleRate });
    } catch {
      try {
        context = new Ctor();
      } catch {
        context = null;
      }
    }
    if (!context) throw hardwareUnavailable();
    record.audioContext = context;
    if (typeof context.createMediaStreamSource !== "function") {
      throw hardwareUnavailable();
    }
    let source: MediaStreamAudioSourceNode;
    try {
      source = context.createMediaStreamSource(stream);
    } catch {
      throw hardwareUnavailable();
    }
    record.sourceNode = source;
    const frameSamples = Math.max(1, Math.round(record.sampleRate * 0.02));
    record.frameSamples = frameSamples;
    record.pendingSamples = new Float32Array(frameSamples);
    record.pendingLength = 0;
    if (typeof context.createScriptProcessor === "function") {
      try {
        const processor = context.createScriptProcessor(256, 1, 1);
        processor.onaudioprocess = (event: AudioProcessingEvent) => {
          try {
            const data = event.inputBuffer?.getChannelData?.(0);
            if (data) this.feedAudioSamples(record, data);
          } catch {
            /* A broken audio callback must not break the stream lifecycle. */
          }
        };
        source.connect(processor);
        let gain: GainNode | null = null;
        if (typeof context.createGain === "function") {
          gain = context.createGain();
          try {
            gain.gain.value = 0;
          } catch {
            /* Gain value assignment is best-effort. */
          }
          processor.connect(gain);
          if (context.destination) gain.connect(context.destination);
        } else if (context.destination) {
          processor.connect(context.destination);
        }
        record.processor = processor;
        record.gainNode = gain;
        try {
          const resumed = context.resume?.();
          if (resumed && typeof resumed.catch === "function") void resumed.catch(() => {});
        } catch {
          /* Resume is best-effort. */
        }
        return;
      } catch {
        /* Fall through to the analyser timer fallback. */
        record.processor = null;
        if (record.gainNode) {
          try {
            record.gainNode.disconnect();
          } catch {
            /* Ignore. */
          }
          record.gainNode = null;
        }
      }
    }
    if (typeof context.createAnalyser === "function") {
      try {
        const analyser = context.createAnalyser();
        analyser.fftSize = nextPowerOfTwo(frameSamples);
        source.connect(analyser);
        let gain: GainNode | null = null;
        if (typeof context.createGain === "function") {
          gain = context.createGain();
          try {
            gain.gain.value = 0;
          } catch {
            /* Gain value assignment is best-effort. */
          }
          analyser.connect(gain);
          if (context.destination) gain.connect(context.destination);
        }
        record.analyser = analyser;
        record.gainNode = gain;
        const timer = setInterval(() => {
          if (record.state !== "active" || !record.analyser) return;
          try {
            const samples = new Float32Array(frameSamples);
            record.analyser.getFloatTimeDomainData(samples);
            this.emitAudioFrame(record, samples);
          } catch {
            /* Ignore single-sample read failures. */
          }
        }, 20);
        record.audioTimer = timer;
        unrefTimer(timer);
        try {
          const resumed = context.resume?.();
          if (resumed && typeof resumed.catch === "function") void resumed.catch(() => {});
        } catch {
          /* Resume is best-effort. */
        }
        return;
      } catch {
        /* Fall through with a connected source and no sample extraction node. */
      }
    }
  }

  private startVideoCapture(
    record: StreamRecord,
    stream: MediaStream,
    kind: "camera" | "screen",
    params: NormalizedOpenParams | NormalizedScreenParams,
  ): void {
    const tracks = streamTracks(stream);
    const videoTrack = tracks.find((track) => track.kind === "video") ?? tracks[0] ?? null;
    let settings: MediaTrackSettings | undefined;
    try {
      if (videoTrack && typeof videoTrack.getSettings === "function") {
        settings = videoTrack.getSettings();
      }
    } catch {
      settings = undefined;
    }
    const maxWidth =
      kind === "screen"
        ? Math.min(1920, (params as NormalizedScreenParams).maxWidth ?? 1280)
        : Math.min(1280, (params as NormalizedOpenParams).maxWidth ?? 640);
    const maxHeight =
      kind === "screen" ? 1920 : Math.min(720, (params as NormalizedOpenParams).maxHeight ?? 480);
    const settingsWidth =
      typeof settings?.width === "number" && settings.width > 0 ? Math.round(settings.width) : null;
    const settingsHeight =
      typeof settings?.height === "number" && settings.height > 0
        ? Math.round(settings.height)
        : null;
    let width = settingsWidth ?? maxWidth;
    let height =
      settingsHeight ??
      (kind === "screen"
        ? Math.max(1, Math.round(width * (9 / 16)))
        : Math.max(1, Math.min(maxHeight, Math.round(width * 0.75))));
    const scale = Math.min(1, maxWidth / width, maxHeight / height);
    if (scale < 1) {
      width = Math.max(1, Math.floor(width * scale));
      height = Math.max(1, Math.floor(height * scale));
    }
    width = Math.max(1, Math.min(1920, width));
    height = Math.max(1, Math.min(1920, height));
    record.width = width;
    record.height = height;
    let video: HTMLVideoElement | null = null;
    if (typeof document !== "undefined" && typeof document.createElement === "function") {
      try {
        video = document.createElement("video");
        video.muted = true;
        video.playsInline = true;
        try {
          video.autoplay = true;
        } catch {
          /* Autoplay hint is optional. */
        }
        try {
          (video as unknown as { srcObject: MediaStream | null }).srcObject = stream;
        } catch {
          /* srcObject assignment may be unavailable in test environments. */
        }
        try {
          const started = video.play?.();
          if (started && typeof started.catch === "function") void started.catch(() => {});
        } catch {
          /* Playback starts when the element becomes ready. */
        }
      } catch {
        video = null;
      }
    }
    record.videoElement = video;
    let canvas: HTMLCanvasElement | null = null;
    let context2d: CanvasRenderingContext2D | null = null;
    if (typeof document !== "undefined" && typeof document.createElement === "function") {
      try {
        canvas = document.createElement("canvas");
        canvas.width = width;
        canvas.height = height;
        if (typeof canvas.getContext === "function") {
          try {
            context2d = canvas.getContext("2d") as CanvasRenderingContext2D | null;
          } catch {
            context2d = null;
          }
        }
      } catch {
        canvas = null;
        context2d = null;
      }
    }
    record.canvas = canvas;
    record.canvasContext = context2d;
    record.videoMimeType = "image/webp";
    const maxFps =
      kind === "screen"
        ? Math.max(1, Math.min(15, (params as NormalizedScreenParams).maxFps ?? 5))
        : Math.max(1, Math.min(30, (params as NormalizedOpenParams).maxFps ?? 30));
    const intervalMs = Math.max(16, Math.floor(1000 / maxFps));
    const timer = setInterval(() => {
      void this.captureVideoFrame(record);
    }, intervalMs);
    record.frameTimer = timer;
    unrefTimer(timer);
  }

  private async captureVideoFrame(record: StreamRecord): Promise<void> {
    if (record.state !== "active" || record.frameEncoding) return;
    const canvas = record.canvas;
    const context2d = record.canvasContext;
    const video = record.videoElement;
    if (!canvas || !context2d || !video) return;
    record.frameEncoding = true;
    try {
      try {
        context2d.drawImage(video, 0, 0, canvas.width, canvas.height);
      } catch {
        return;
      }
      const mimeType = record.videoMimeType;
      if (typeof canvas.toBlob !== "function") return;
      const bytes = await new Promise<Uint8Array | null>((resolve) => {
        let settled = false;
        const finish = (value: Uint8Array | null) => {
          if (settled) return;
          settled = true;
          resolve(value);
        };
        try {
          canvas.toBlob(
            (blob) => {
              if (!blob || blob.size <= 0 || blob.size > MAX_MEDIA_VIDEO_FRAME_BYTES) {
                finish(null);
                return;
              }
              void readBlobBytes(blob).then(
                (value) => {
                  if (value.byteLength <= 0 || value.byteLength > MAX_MEDIA_VIDEO_FRAME_BYTES) {
                    finish(null);
                    return;
                  }
                  finish(new Uint8Array(value));
                },
                () => finish(null),
              );
            },
            mimeType,
            0.8,
          );
        } catch {
          finish(null);
        }
      });
      if (!bytes || record.state !== "active") return;
      if (canvas.width < 1 || canvas.height < 1) return;
      this.enqueueFrame(record, {
        type: "mediaVideoFrame",
        streamId: record.streamId,
        mimeType,
        width: Math.min(1920, canvas.width),
        height: Math.min(1920, canvas.height),
        frame: bytes,
        seq: record.videoSeq,
      });
      record.videoSeq += 1;
    } finally {
      record.frameEncoding = false;
    }
  }

  private async attachMedia(record: StreamRecord, params: StreamParams): Promise<void> {
    let stream: MediaStream;
    if (params.kind === "microphone") {
      const sampleRate = params.sampleRate ?? 16000;
      const constraints: MediaStreamConstraints = {
        audio: {
          channelCount: 1,
          sampleRate: { ideal: sampleRate },
        },
        video: false,
      };
      stream = await this.requestUserMedia("microphone", constraints);
      const tracks = streamTracks(stream);
      if (tracks.length === 0) {
        stopTracks(tracks);
        throw hardwareUnavailable();
      }
      record.mediaStream = stream;
      record.tracks = tracks;
      record.sampleRate = sampleRate;
      record.frameSamples = Math.max(1, Math.round(sampleRate * 0.02));
      try {
        this.startAudioCapture(record, stream);
      } catch (error) {
        this.stopRecordResources(record);
        throw error;
      }
      return;
    }
    if (params.kind === "camera") {
      const facingMode = params.facingMode ?? "user";
      const maxWidth = params.maxWidth ?? 640;
      const maxHeight = params.maxHeight ?? 480;
      const maxFps = params.maxFps ?? 30;
      const constraints: MediaStreamConstraints = {
        audio: false,
        video: {
          facingMode: { ideal: facingMode },
          width: { max: maxWidth },
          height: { max: maxHeight },
          frameRate: { max: maxFps },
        },
      };
      stream = await this.requestUserMedia("camera", constraints);
      const tracks = streamTracks(stream);
      if (tracks.length === 0) {
        stopTracks(tracks);
        throw hardwareUnavailable();
      }
      record.mediaStream = stream;
      record.tracks = tracks;
      try {
        this.startVideoCapture(record, stream, "camera", params);
      } catch (error) {
        this.stopRecordResources(record);
        throw error;
      }
      return;
    }
    const screenParams = params as NormalizedScreenParams;
    stream = await this.requestDisplayMedia({
      video: {
        frameRate: { max: screenParams.maxFps },
        width: { max: screenParams.maxWidth },
      },
      audio: false,
    });
    const tracks = streamTracks(stream);
    if (tracks.length === 0) {
      stopTracks(tracks);
      throw hardwareUnavailable();
    }
    record.mediaStream = stream;
    record.tracks = tracks;
    try {
      this.startVideoCapture(record, stream, "screen", screenParams);
    } catch (error) {
      this.stopRecordResources(record);
      throw error;
    }
  }

  private createRecord(streamId: string, kind: MediaKind, params: StreamParams): StreamRecord {
    return {
      streamId,
      kind,
      state: "active",
      params,
      mediaStream: null,
      tracks: [],
      audioContext: null,
      sourceNode: null,
      processor: null,
      gainNode: null,
      analyser: null,
      audioTimer: null,
      pendingSamples: null,
      pendingLength: 0,
      frameSamples: 0,
      sampleRate:
        kind === "microphone" ? ((params as NormalizedOpenParams).sampleRate ?? 16000) : 0,
      videoElement: null,
      canvas: null,
      canvasContext: null,
      frameTimer: null,
      frameEncoding: false,
      videoMimeType: "image/webp",
      audioSeq: 0,
      videoSeq: 0,
      ...(kind === "screen" ? { width: (params as NormalizedScreenParams).maxWidth } : {}),
      frameQueue: [],
      inFlight: 0,
      pumping: false,
    };
  }

  private countStreamsForKind(kind: MediaKind): number {
    let count = 0;
    for (const record of this.streams.values()) {
      if (record.kind === kind) count += 1;
    }
    for (const pendingKind of this.pendingStreams.values()) {
      if (pendingKind === kind) count += 1;
    }
    return count;
  }

  private reserveSlot(streamId: string, kind: MediaKind): () => void {
    if (
      this.countStreamsForKind(kind) >= MAX_MEDIA_STREAMS_PER_KIND ||
      this.streams.size + this.pendingStreams.size >= MAX_MEDIA_STREAMS_TOTAL
    ) {
      throw captureBusy();
    }
    this.pendingStreams.set(streamId, kind);
    let released = false;
    return () => {
      if (!released) {
        released = true;
        this.pendingStreams.delete(streamId);
      }
    };
  }

  async openStream(args: OpenStreamArgs): Promise<OpenStreamResult> {
    if (this.destroyed) throw hardwareUnavailable("当前房间已关闭");
    const params = validateOpenArgs(args);
    const streamId = randomUuid();
    const record = this.createRecord(streamId, params.kind, params);
    const revokeEpoch = this.kindRevokeEpoch[params.kind];
    const releaseSlot = this.reserveSlot(streamId, params.kind);
    try {
      await this.attachMedia(record, params);
      if (this.destroyed) {
        this.stopRecordResources(record);
        throw hardwareUnavailable("当前房间已关闭");
      }
      if (this.kindRevokeEpoch[params.kind] !== revokeEpoch) {
        this.stopRecordResources(record);
        throw permissionDeniedByUser("媒体权限已撤销");
      }
      this.streams.set(streamId, record);
    } finally {
      releaseSlot();
    }
    this.updateIndicators();
    if (typeof document !== "undefined" && document.visibilityState === "hidden") {
      this.stopRecordResources(record);
      record.state = "suspended";
      this.emitStreamState(record, "suspended", "background");
      this.updateIndicators();
    }
    if (params.kind === "microphone") {
      return {
        streamId,
        kind: "microphone",
        sampleRate: record.sampleRate,
      };
    }
    return {
      streamId,
      kind: "camera",
      width: record.width ?? params.maxWidth ?? 640,
      height: record.height ?? params.maxHeight ?? 480,
    };
  }

  async captureScreen(args: CaptureScreenArgs = {}): Promise<CaptureScreenResult> {
    if (this.destroyed) throw hardwareUnavailable("当前房间已关闭");
    const params = validateScreenArgs(args);
    const streamId = randomUuid();
    const record = this.createRecord(streamId, "screen", params);
    const revokeEpoch = this.kindRevokeEpoch.screen;
    const releaseSlot = this.reserveSlot(streamId, "screen");
    try {
      await this.attachMedia(record, params);
      if (this.destroyed) {
        this.stopRecordResources(record);
        throw hardwareUnavailable("当前房间已关闭");
      }
      if (this.kindRevokeEpoch.screen !== revokeEpoch) {
        this.stopRecordResources(record);
        throw permissionDeniedByUser("媒体权限已撤销");
      }
      this.streams.set(streamId, record);
    } finally {
      releaseSlot();
    }
    this.updateIndicators();
    if (typeof document !== "undefined" && document.visibilityState === "hidden") {
      this.stopRecordResources(record);
      this.streams.delete(streamId);
      record.state = "ended";
      this.emitStreamState(record, "ended", "background");
      this.updateIndicators();
    }
    return {
      streamId,
      width: record.width ?? params.maxWidth,
      height: record.height ?? Math.max(1, Math.round(params.maxWidth * (9 / 16))),
    };
  }

  async closeStream(streamId: string): Promise<{ ok: true }> {
    if (typeof streamId !== "string" || streamId.length === 0) {
      throw validationError("媒体流标识无效");
    }
    const record = this.streams.get(streamId);
    if (!record) {
      throw codedError("RESOURCE_NOT_FOUND", "媒体流不存在或已关闭", {
        status: 404,
        retryable: false,
      });
    }
    this.stopRecordResources(record);
    this.streams.delete(streamId);
    record.state = "ended";
    this.emitStreamState(record, "ended", "closed");
    this.updateIndicators();
    return { ok: true };
  }

  suspendAllForHidden(): void {
    if (this.destroyed) return;
    for (const record of Array.from(this.streams.values())) {
      if (record.state !== "active") continue;
      this.stopRecordResources(record);
      if (record.kind === "screen") {
        this.streams.delete(record.streamId);
        record.state = "ended";
        this.emitStreamState(record, "ended", "background");
      } else {
        record.state = "suspended";
        this.emitStreamState(record, "suspended", "background");
      }
    }
    this.updateIndicators();
  }

  private async resumeSuspendedStreams(): Promise<void> {
    if (this.destroyed) return;
    if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
    for (const record of Array.from(this.streams.values())) {
      if (record.state !== "suspended") continue;
      if (record.kind === "screen") {
        this.streams.delete(record.streamId);
        record.state = "ended";
        this.emitStreamState(record, "ended", "background");
        this.updateIndicators();
        continue;
      }
      const permission = record.kind === "microphone" ? "media.microphone" : "media.camera";
      let allowed = true;
      if (this.options.isPermissionGranted) {
        try {
          allowed = (await this.options.isPermissionGranted(permission)) !== false;
        } catch {
          allowed = false;
        }
      }
      if (this.destroyed || record.state !== "suspended") continue;
      if (!allowed) {
        this.streams.delete(record.streamId);
        record.state = "revoked";
        this.emitStreamState(record, "revoked", "permission_revoked");
        this.updateIndicators();
        continue;
      }
      try {
        await this.attachMedia(record, record.params);
        if (this.destroyed || record.state !== "suspended") {
          this.stopRecordResources(record);
          continue;
        }
        record.state = "active";
        this.emitStreamState(record, "active");
        this.updateIndicators();
      } catch {
        if (!this.destroyed && record.state === "suspended") {
          this.stopRecordResources(record);
          this.streams.delete(record.streamId);
          record.state = "ended";
          this.emitStreamState(record, "ended", "resume_failed");
          this.updateIndicators();
        }
      }
    }
  }

  revokePermission(permission: string): void {
    if (this.destroyed) return;
    const targetKind =
      permission === "media.microphone"
        ? "microphone"
        : permission === "media.camera"
          ? "camera"
          : null;
    if (!targetKind) return;
    this.kindRevokeEpoch[targetKind] += 1;
    let changed = false;
    for (const record of Array.from(this.streams.values())) {
      if (record.kind !== targetKind) continue;
      this.stopRecordResources(record);
      this.streams.delete(record.streamId);
      record.state = "revoked";
      this.emitStreamState(record, "revoked", "permission_revoked");
      changed = true;
    }
    if (changed) this.updateIndicators();
  }

  revokeAll(reason = "revoked"): void {
    if (this.destroyed) return;
    this.kindRevokeEpoch.microphone += 1;
    this.kindRevokeEpoch.camera += 1;
    this.kindRevokeEpoch.screen += 1;
    for (const record of Array.from(this.streams.values())) {
      this.stopRecordResources(record);
      this.streams.delete(record.streamId);
      record.state = "revoked";
      this.emitStreamState(record, "revoked", reason);
    }
    this.updateIndicators();
  }

  destroy(): void {
    if (this.destroyed) return;
    // Stop every hardware track before detaching listeners.
    this.destroyed = true;
    this.kindRevokeEpoch.microphone += 1;
    this.kindRevokeEpoch.camera += 1;
    this.kindRevokeEpoch.screen += 1;
    this.pendingStreams.clear();
    if (typeof document !== "undefined" && typeof document.removeEventListener === "function") {
      document.removeEventListener("visibilitychange", this.visibilityHandler);
    }
    if (this.unsubscribePermission) {
      this.unsubscribePermission();
      this.unsubscribePermission = null;
    }
    for (const record of Array.from(this.streams.values())) {
      const wasActive = record.state === "active" || record.state === "suspended";
      this.stopRecordResources(record);
      record.state = "ended";
      if (wasActive) this.emitStreamState(record, "ended", "room_closed");
    }
    this.streams.clear();
    this.updateIndicators();
  }
}

export function createMediaBroker(options: MediaBrokerOptions = {}): MediaBroker {
  return new MediaBroker(options);
}
