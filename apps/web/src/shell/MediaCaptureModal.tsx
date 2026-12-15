import { Badge, Button, MessageBar, MessageBarBody } from "@daydream/ui";
import {
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
} from "@fluentui/react-components";
import { CameraRegular as Camera, MicRegular as Mic } from "@fluentui/react-icons";
import { useEffect, useRef, useState } from "react";
import type { MediaCaptureRequest, MediaCaptureResult } from "./PluginFrame.js";

type CaptureKind = "photo" | "audio";
type FacingMode = "user" | "environment";
type ImageMimeType = "image/webp" | "image/jpeg";

interface PhotoOptions {
  facingMode: FacingMode;
  maxDimension: number;
  quality: number;
  mimeType: ImageMimeType;
}

interface AudioOptions {
  maxDurationSec: number;
}

interface PhotoPreview {
  url: string;
  revocable: boolean;
  bytes: Uint8Array;
  mimeType: string;
  width: number;
  height: number;
}

interface AudioPreview {
  url: string;
  revocable: boolean;
  bytes: Uint8Array;
  mimeType: string;
  durationMs: number;
}

type WavAudioContext = AudioContext & {
  createScriptProcessor?: (
    bufferSize?: number,
    numberOfInputChannels?: number,
    numberOfOutputChannels?: number,
  ) => ScriptProcessorNode;
};

export interface MediaCaptureModalProps {
  open?: boolean;
  request?: MediaCaptureRequest;
  kind?: CaptureKind;
  mode?: CaptureKind;
  options?: Record<string, unknown>;
  facingMode?: "user" | "environment";
  maxDimension?: number;
  quality?: number;
  mimeType?: "image/webp" | "image/jpeg";
  maxDurationSec?: number;
  appName?: string;
  sandbox?: boolean;
  onConfirm?: (result: MediaCaptureResult) => void;
  onResult?: (result: MediaCaptureResult) => void;
  onComplete?: (result: MediaCaptureResult) => void;
  onCapture?: (result: MediaCaptureResult) => void;
  onCancel?: () => void;
  onClose?: () => void;
}

const EMPTY_PHOTO_PREVIEW: PhotoPreview | null = null;

function normalizePhotoOptions(raw: unknown): PhotoOptions {
  const source =
    raw && typeof raw === "object"
      ? (raw as Record<string, unknown>)
      : ({} as Record<string, unknown>);
  const facingMode: FacingMode = source.facingMode === "environment" ? "environment" : "user";
  const rawDimension =
    typeof source.maxDimension === "number" && Number.isFinite(source.maxDimension)
      ? Math.floor(source.maxDimension)
      : 1280;
  const maxDimension = Math.max(64, Math.min(4096, rawDimension));
  const rawQuality =
    typeof source.quality === "number" && Number.isFinite(source.quality) ? source.quality : 0.9;
  const quality = Math.max(0.1, Math.min(1, rawQuality));
  const mimeType: ImageMimeType = source.mimeType === "image/jpeg" ? "image/jpeg" : "image/webp";
  return { facingMode, maxDimension, quality, mimeType };
}

function normalizeAudioOptions(raw: unknown): AudioOptions {
  const source =
    raw && typeof raw === "object"
      ? (raw as Record<string, unknown>)
      : ({} as Record<string, unknown>);
  const rawDuration =
    typeof source.maxDurationSec === "number" && Number.isFinite(source.maxDurationSec)
      ? Math.floor(source.maxDurationSec)
      : 30;
  const maxDurationSec = Math.max(5, Math.min(120, rawDuration));
  return { maxDurationSec };
}

function formatDuration(ms: number): string {
  const totalSeconds = Math.max(0, Math.floor(ms / 1000));
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${pad(minutes)}:${pad(seconds)}`;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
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

function collectTracks(stream: MediaStream | null): MediaStreamTrack[] {
  if (!stream) return [];
  const tracks: MediaStreamTrack[] = [];
  const append = (value: unknown) => {
    if (!Array.isArray(value)) return;
    for (const item of value) {
      if (item && typeof item === "object") tracks.push(item as MediaStreamTrack);
    }
  };
  try {
    if (typeof stream.getTracks === "function") append(stream.getTracks());
  } catch {
    /* Fall back to typed track getters. */
  }
  if (tracks.length === 0) {
    try {
      if (typeof stream.getAudioTracks === "function") append(stream.getAudioTracks());
    } catch {
      /* Ignore getter failures. */
    }
  }
  if (tracks.length === 0) {
    try {
      if (typeof stream.getVideoTracks === "function") append(stream.getVideoTracks());
    } catch {
      /* Ignore getter failures. */
    }
  }
  if (tracks.length === 0) {
    try {
      append((stream as unknown as { tracks?: unknown }).tracks);
    } catch {
      /* Ignore fallback failures. */
    }
  }
  return tracks;
}

function stopStreamTracks(stream: MediaStream | null): void {
  for (const track of collectTracks(stream)) {
    try {
      track.stop();
    } catch {
      /* Stopping an ended track is harmless. */
    }
  }
}

function revokeObjectUrl(url: string, revocable: boolean): void {
  if (!revocable) return;
  try {
    if (typeof URL !== "undefined" && typeof URL.revokeObjectURL === "function") {
      URL.revokeObjectURL(url);
    }
  } catch {
    /* Revocation is best-effort. */
  }
}

function createPreviewUrl(blob: Blob): { url: string; revocable: boolean } {
  try {
    if (typeof URL !== "undefined" && typeof URL.createObjectURL === "function") {
      const url = URL.createObjectURL(blob);
      if (typeof url === "string" && url.length > 0) return { url, revocable: true };
    }
  } catch {
    /* Fall through to an inert preview URL when object URLs are unavailable. */
  }
  const canRevoke = typeof URL !== "undefined" && typeof URL.revokeObjectURL === "function";
  return { url: `blob:daydream-capture-${Date.now()}`, revocable: canRevoke };
}

function canvasToBlob(
  canvas: HTMLCanvasElement,
  mimeType: string,
  quality: number,
): Promise<Blob | null> {
  return new Promise<Blob | null>((resolve) => {
    try {
      if (typeof canvas.toBlob !== "function") {
        resolve(null);
        return;
      }
      canvas.toBlob(
        (blob) => {
          resolve(blob && blob.size > 0 ? blob : null);
        },
        mimeType,
        quality,
      );
    } catch {
      resolve(null);
    }
  });
}

function decodeDataUrl(dataUrl: string): { bytes: Uint8Array; mimeType: string } | null {
  const match = /^data:([^;,]+)?(;base64)?,(.*)$/.exec(dataUrl);
  if (!match) return null;
  const rawMime = match[1];
  const mimeType = typeof rawMime === "string" && rawMime.length > 0 ? rawMime : "image/webp";
  const isBase64 = match[2] === ";base64";
  const payload = match[3] ?? "";
  try {
    if (isBase64) {
      const binary = atob(payload);
      const bytes = new Uint8Array(binary.length);
      for (let index = 0; index < binary.length; index += 1) {
        bytes[index] = binary.charCodeAt(index);
      }
      return { bytes, mimeType };
    }
    const text = decodeURIComponent(payload);
    return { bytes: new TextEncoder().encode(text), mimeType };
  } catch {
    return null;
  }
}

async function exportCanvasImage(
  canvas: HTMLCanvasElement,
  mimeType: string,
  quality: number,
): Promise<{ bytes: Uint8Array; mimeType: string } | null> {
  const blob = await canvasToBlob(canvas, mimeType, quality);
  if (blob) {
    try {
      const bytes = await readBlobBytes(blob);
      if (bytes.byteLength > 0) return { bytes, mimeType: blob.type || mimeType };
    } catch {
      /* Fall back to a data URL export below. */
    }
  }
  try {
    if (typeof canvas.toDataURL === "function") {
      const decoded = decodeDataUrl(canvas.toDataURL(mimeType, quality));
      if (decoded && decoded.bytes.byteLength > 0) return decoded;
    }
  } catch {
    /* Ignore data URL export failures. */
  }
  return null;
}

function encodeWavPcm(chunks: readonly Float32Array[], sampleRate: number): Uint8Array {
  let sampleCount = 0;
  for (const chunk of chunks) sampleCount += chunk.length;
  const buffer = new ArrayBuffer(44 + sampleCount * 2);
  const view = new DataView(buffer);
  const writeAscii = (offset: number, text: string) => {
    for (let index = 0; index < text.length; index += 1) {
      view.setUint8(offset + index, text.charCodeAt(index));
    }
  };
  writeAscii(0, "RIFF");
  view.setUint32(4, 36 + sampleCount * 2, true);
  writeAscii(8, "WAVE");
  writeAscii(12, "fmt ");
  view.setUint32(16, 16, true);
  view.setUint16(20, 1, true);
  view.setUint16(22, 1, true);
  view.setUint32(24, sampleRate, true);
  view.setUint32(28, sampleRate * 2, true);
  view.setUint16(32, 2, true);
  view.setUint16(34, 16, true);
  writeAscii(36, "data");
  view.setUint32(40, sampleCount * 2, true);
  let offset = 44;
  for (const chunk of chunks) {
    for (let index = 0; index < chunk.length; index += 1) {
      const raw = chunk[index] ?? 0;
      const sample = Math.max(-1, Math.min(1, raw));
      view.setInt16(offset, sample < 0 ? sample * 0x8000 : sample * 0x7fff, true);
      offset += 2;
    }
  }
  return new Uint8Array(buffer);
}

export function MediaCaptureModal({
  open = true,
  request,
  kind,
  mode,
  options,
  facingMode: facingModeProp,
  maxDimension,
  quality,
  mimeType,
  maxDurationSec,
  appName = "小程序",
  sandbox = false,
  onConfirm,
  onResult,
  onComplete,
  onCapture,
  onCancel,
  onClose,
}: MediaCaptureModalProps) {
  const captureKind: CaptureKind = request?.kind ?? kind ?? mode ?? "photo";
  const mergedOptions: Record<string, unknown> = {
    ...(options ?? {}),
    ...(facingModeProp !== undefined ? { facingMode: facingModeProp } : {}),
    ...(maxDimension !== undefined ? { maxDimension } : {}),
    ...(quality !== undefined ? { quality } : {}),
    ...(mimeType !== undefined ? { mimeType } : {}),
    ...(maxDurationSec !== undefined ? { maxDurationSec } : {}),
  };
  const initialOptions = request?.options ?? mergedOptions;
  const photoOptions = normalizePhotoOptions(initialOptions);
  const audioOptions = normalizeAudioOptions(initialOptions);

  const [finished, setFinished] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [stream, setStream] = useState<MediaStream | null>(null);
  const [facingMode, setFacingMode] = useState<FacingMode>(photoOptions.facingMode);
  const [photoPreview, setPhotoPreview] = useState<PhotoPreview | null>(EMPTY_PHOTO_PREVIEW);
  const [photoBusy, setPhotoBusy] = useState(false);
  const [audioStage, setAudioStage] = useState<"idle" | "recording" | "preview">("idle");
  const [elapsedMs, setElapsedMs] = useState(0);
  const [audioPreview, setAudioPreview] = useState<AudioPreview | null>(null);

  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const runIdRef = useRef(0);
  const settledRef = useRef(false);
  const disposedRef = useRef(false);
  const photoPreviewRef = useRef<PhotoPreview | null>(null);
  const audioPreviewRef = useRef<AudioPreview | null>(null);
  const recorderRef = useRef<MediaRecorder | null>(null);
  const chunksRef = useRef<Blob[]>([]);
  const audioContextRef = useRef<WavAudioContext | null>(null);
  const sourceNodeRef = useRef<MediaStreamAudioSourceNode | null>(null);
  const processorRef = useRef<ScriptProcessorNode | null>(null);
  const gainNodeRef = useRef<GainNode | null>(null);
  const samplesRef = useRef<Float32Array[]>([]);
  const sampleRateRef = useRef<number>(44100);
  const timerRef = useRef<number | null>(null);
  const stopFallbackTimerRef = useRef<number | null>(null);
  const elapsedRef = useRef(0);
  const audioFinalizedRef = useRef(false);
  const cleanupRef = useRef<() => void>(() => {});
  const cancelRef = useRef<() => void>(() => {});
  const launchRef = useRef<() => void>(() => {});
  const onCancelRef = useRef(onCancel ?? onClose);
  onCancelRef.current = onCancel ?? onClose;
  const deliverRef = useRef(onConfirm ?? onResult ?? onComplete ?? onCapture);
  deliverRef.current = onConfirm ?? onResult ?? onComplete ?? onCapture;

  function clearTimer() {
    if (timerRef.current !== null) {
      window.clearInterval(timerRef.current);
      timerRef.current = null;
    }
    if (stopFallbackTimerRef.current !== null) {
      window.clearTimeout(stopFallbackTimerRef.current);
      stopFallbackTimerRef.current = null;
    }
  }

  function stopCurrentStream() {
    const active = streamRef.current;
    streamRef.current = null;
    stopStreamTracks(active);
    const video = videoRef.current;
    if (video) {
      try {
        video.pause();
      } catch {
        /* Pause is best-effort. */
      }
      try {
        (video as unknown as { srcObject: MediaStream | null }).srcObject = null;
      } catch {
        /* Detach is best-effort. */
      }
    }
  }

  function stopRecorderSilently() {
    const recorder = recorderRef.current;
    recorderRef.current = null;
    if (!recorder) return;
    try {
      recorder.ondataavailable = null;
    } catch {
      /* Ignore handler cleanup failures. */
    }
    try {
      recorder.onstop = null;
    } catch {
      /* Ignore handler cleanup failures. */
    }
    try {
      recorder.onerror = null;
    } catch {
      /* Ignore handler cleanup failures. */
    }
    try {
      if (recorder.state !== "inactive" && typeof recorder.stop === "function") recorder.stop();
    } catch {
      /* Ignore recorder teardown failures. */
    }
  }

  function teardownAudioGraph() {
    const processor = processorRef.current;
    processorRef.current = null;
    if (processor) {
      try {
        processor.onaudioprocess = null;
      } catch {
        /* Ignore handler cleanup failures. */
      }
      try {
        processor.disconnect();
      } catch {
        /* Ignore disconnect failures. */
      }
    }
    const source = sourceNodeRef.current;
    sourceNodeRef.current = null;
    if (source) {
      try {
        source.disconnect();
      } catch {
        /* Ignore disconnect failures. */
      }
    }
    const gain = gainNodeRef.current;
    gainNodeRef.current = null;
    if (gain) {
      try {
        gain.disconnect();
      } catch {
        /* Ignore disconnect failures. */
      }
    }
    const context = audioContextRef.current;
    audioContextRef.current = null;
    if (context) {
      try {
        const closing = context.close?.();
        if (closing && typeof closing.catch === "function") void closing.catch(() => {});
      } catch {
        /* Ignore close failures. */
      }
    }
    samplesRef.current = [];
  }

  function revokePhotoPreview() {
    const preview = photoPreviewRef.current;
    photoPreviewRef.current = null;
    if (preview) revokeObjectUrl(preview.url, preview.revocable);
  }

  function revokeAudioPreview() {
    const preview = audioPreviewRef.current;
    audioPreviewRef.current = null;
    if (preview) revokeObjectUrl(preview.url, preview.revocable);
  }

  function cleanupMedia() {
    disposedRef.current = true;
    runIdRef.current += 1;
    clearTimer();
    stopRecorderSilently();
    teardownAudioGraph();
    stopCurrentStream();
    revokePhotoPreview();
    revokeAudioPreview();
  }

  cleanupRef.current = cleanupMedia;

  async function startCamera(nextFacing: FacingMode) {
    const runId = ++runIdRef.current;
    stopCurrentStream();
    setStream(null);
    setError(null);
    const mediaDevices = typeof navigator !== "undefined" ? navigator.mediaDevices : undefined;
    if (!mediaDevices || typeof mediaDevices.getUserMedia !== "function") {
      setError("当前环境不支持摄像头采集。");
      return;
    }
    try {
      const media = await mediaDevices.getUserMedia({ video: { facingMode: nextFacing } });
      if (runId !== runIdRef.current || settledRef.current) {
        stopStreamTracks(media);
        return;
      }
      streamRef.current = media;
      setStream(media);
    } catch {
      if (runId === runIdRef.current && !settledRef.current) {
        setError("无法打开摄像头，请检查系统或浏览器权限。");
      }
    }
  }

  async function capturePhoto() {
    if (photoBusy || settledRef.current) return;
    setPhotoBusy(true);
    setError(null);
    try {
      const video = videoRef.current;
      const sourceWidth =
        video && typeof video.videoWidth === "number" && video.videoWidth > 0
          ? video.videoWidth
          : 640;
      const sourceHeight =
        video && typeof video.videoHeight === "number" && video.videoHeight > 0
          ? video.videoHeight
          : 480;
      const maxDimension = Math.max(64, Math.min(4096, photoOptions.maxDimension));
      const scale = Math.min(1, maxDimension / Math.max(sourceWidth, sourceHeight));
      const targetWidth = Math.max(1, Math.round(sourceWidth * scale));
      const targetHeight = Math.max(1, Math.round(sourceHeight * scale));
      const canvas = document.createElement("canvas");
      canvas.width = targetWidth;
      canvas.height = targetHeight;
      const context = canvas.getContext("2d");
      if (context && video) {
        context.drawImage(video, 0, 0, targetWidth, targetHeight);
      }
      const exported = await exportCanvasImage(canvas, photoOptions.mimeType, photoOptions.quality);
      if (!exported || exported.bytes.byteLength === 0) throw Error("CAPTURE_EMPTY");
      if (settledRef.current || disposedRef.current) return;
      const blob = new Blob([toArrayBuffer(exported.bytes)], { type: exported.mimeType });
      const { url, revocable } = createPreviewUrl(blob);
      revokePhotoPreview();
      const preview: PhotoPreview = {
        url,
        revocable,
        bytes: exported.bytes,
        mimeType: exported.mimeType,
        width: targetWidth,
        height: targetHeight,
      };
      photoPreviewRef.current = preview;
      setPhotoPreview(preview);
      stopCurrentStream();
      setStream(null);
    } catch {
      if (!settledRef.current && !disposedRef.current) setError("拍摄失败，请重试。");
    } finally {
      setPhotoBusy(false);
    }
  }

  function retakePhoto() {
    revokePhotoPreview();
    setPhotoPreview(null);
    setError(null);
    void startCamera(facingMode);
  }

  function flipCamera() {
    const next: FacingMode = facingMode === "user" ? "environment" : "user";
    setFacingMode(next);
    setError(null);
    void startCamera(next);
  }

  function confirmPhoto() {
    const preview = photoPreviewRef.current;
    if (!preview || settledRef.current) return;
    settledRef.current = true;
    const bytes = new Uint8Array(preview.bytes);
    const result: MediaCaptureResult = {
      bytes,
      mimeType: preview.mimeType,
      name: preview.mimeType === "image/jpeg" ? "capture.jpg" : "capture.webp",
      width: preview.width,
      height: preview.height,
    };
    cleanupMedia();
    setPhotoPreview(null);
    setFinished(true);
    deliverRef.current?.(result);
  }

  function startRecordingTimer(maxDurationSec: number) {
    elapsedRef.current = 0;
    setElapsedMs(0);
    timerRef.current = window.setInterval(() => {
      const elapsed = elapsedRef.current + 200;
      elapsedRef.current = elapsed;
      setElapsedMs(elapsed);
      if (elapsed >= maxDurationSec * 1000) {
        stopAudioRecording();
      }
    }, 200);
  }

  async function finalizeAudioBlob(
    blob: Blob,
    durationMs: number,
    directBytes?: Uint8Array,
    directMime?: string,
  ) {
    try {
      const bytes = directBytes ?? (await readBlobBytes(blob));
      if (settledRef.current || disposedRef.current) return;
      if (bytes.byteLength === 0) {
        setError("录音结果为空，请重试。");
        setAudioStage("idle");
        return;
      }
      const mimeType = directMime ?? (blob.type || "audio/webm");
      const { url, revocable } = createPreviewUrl(blob);
      revokeAudioPreview();
      const preview: AudioPreview = {
        url,
        revocable,
        bytes,
        mimeType,
        durationMs: Math.max(0, Math.floor(durationMs)),
      };
      audioPreviewRef.current = preview;
      setAudioPreview(preview);
      setAudioStage("preview");
    } catch {
      if (!settledRef.current && !disposedRef.current) {
        setError("录音处理失败，请重试。");
        setAudioStage("idle");
      }
    }
  }

  function finalizeWavRecording() {
    if (audioFinalizedRef.current || settledRef.current) return;
    audioFinalizedRef.current = true;
    clearTimer();
    const durationMs = Math.max(0, elapsedRef.current);
    const samples = samplesRef.current.slice();
    const sampleRate = sampleRateRef.current > 0 ? sampleRateRef.current : 44100;
    teardownAudioGraph();
    stopCurrentStream();
    const bytes = encodeWavPcm(samples, sampleRate);
    const blob = new Blob([toArrayBuffer(bytes)], { type: "audio/wav" });
    stopRecorderSilently();
    setStream(null);
    void finalizeAudioBlob(blob, durationMs, bytes, "audio/wav");
  }

  function finalizeAudioRecording() {
    if (audioFinalizedRef.current || settledRef.current) return;
    audioFinalizedRef.current = true;
    clearTimer();
    const durationMs = Math.max(0, elapsedRef.current);
    const chunks = chunksRef.current.slice();
    chunksRef.current = [];
    const recorder = recorderRef.current;
    const recorderMime =
      recorder && typeof recorder.mimeType === "string" && recorder.mimeType.length > 0
        ? recorder.mimeType
        : chunks[0]?.type || "audio/webm";
    stopRecorderSilently();
    teardownAudioGraph();
    stopCurrentStream();
    setStream(null);
    const blob = new Blob(chunks, { type: recorderMime });
    void finalizeAudioBlob(blob, durationMs);
  }

  function stopAudioRecording() {
    clearTimer();
    const recorder = recorderRef.current;
    if (recorder) {
      if (audioFinalizedRef.current || settledRef.current) return;
      if (recorder.state === "inactive") {
        finalizeAudioRecording();
        return;
      }
      try {
        if (typeof recorder.stop === "function") recorder.stop();
      } catch {
        finalizeAudioRecording();
        return;
      }
      if (!audioFinalizedRef.current) {
        stopFallbackTimerRef.current = window.setTimeout(() => {
          stopFallbackTimerRef.current = null;
          if (!audioFinalizedRef.current && !settledRef.current) finalizeAudioRecording();
        }, 300);
      }
      return;
    }
    if (audioContextRef.current || samplesRef.current.length > 0) {
      finalizeWavRecording();
      return;
    }
    finalizeAudioRecording();
  }

  function startWavFallback(media: MediaStream, runId: number) {
    const ContextCtor: (new () => AudioContext) | undefined =
      typeof AudioContext !== "undefined"
        ? AudioContext
        : (globalThis as unknown as { webkitAudioContext?: new () => AudioContext })
            .webkitAudioContext;
    if (!ContextCtor) {
      clearTimer();
      stopCurrentStream();
      setStream(null);
      setError("当前环境不支持录音。");
      return;
    }
    let context: WavAudioContext;
    try {
      context = new ContextCtor() as WavAudioContext;
    } catch {
      clearTimer();
      stopCurrentStream();
      setStream(null);
      setError("无法启动音频录制上下文。");
      return;
    }
    if (typeof context.createMediaStreamSource !== "function") {
      try {
        void context.close?.();
      } catch {
        /* Ignore close failures. */
      }
      clearTimer();
      stopCurrentStream();
      setStream(null);
      setError("当前环境不支持音频采集。");
      return;
    }
    audioContextRef.current = context;
    sampleRateRef.current =
      typeof context.sampleRate === "number" && context.sampleRate > 0 ? context.sampleRate : 44100;
    samplesRef.current = [];
    try {
      const source = context.createMediaStreamSource(media);
      sourceNodeRef.current = source;
      let processor: ScriptProcessorNode | null = null;
      if (typeof context.createScriptProcessor === "function") {
        processor = context.createScriptProcessor(4096, 1, 1);
        processor.onaudioprocess = (event: AudioProcessingEvent) => {
          if (runId !== runIdRef.current || settledRef.current) return;
          try {
            const channel = event.inputBuffer.getChannelData(0);
            if (channel && channel.length > 0) {
              samplesRef.current.push(new Float32Array(channel));
            }
          } catch {
            /* Ignore single-buffer capture failures. */
          }
        };
        processorRef.current = processor;
        source.connect(processor);
        let gain: GainNode | null = null;
        if (typeof context.createGain === "function") {
          gain = context.createGain();
          try {
            gain.gain.value = 0;
          } catch {
            /* Gain assignment is best-effort. */
          }
          gainNodeRef.current = gain;
          processor.connect(gain);
          try {
            gain.connect(context.destination);
          } catch {
            /* Destination connection is best-effort. */
          }
        } else if (context.destination) {
          try {
            processor.connect(context.destination);
          } catch {
            /* Destination connection is best-effort. */
          }
        }
      }
      try {
        const resumed = context.resume?.();
        if (resumed && typeof resumed.catch === "function") void resumed.catch(() => {});
      } catch {
        /* Resume is best-effort. */
      }
      if (runId !== runIdRef.current || settledRef.current) {
        cleanupMedia();
        return;
      }
      audioFinalizedRef.current = false;
      setAudioStage("recording");
    } catch {
      clearTimer();
      teardownAudioGraph();
      stopCurrentStream();
      setStream(null);
      setError("无法启动录音，请检查系统或浏览器权限。");
    }
  }

  async function startAudioRecording() {
    const runId = ++runIdRef.current;
    clearTimer();
    stopRecorderSilently();
    teardownAudioGraph();
    stopCurrentStream();
    revokeAudioPreview();
    setAudioPreview(null);
    setAudioStage("idle");
    setElapsedMs(0);
    elapsedRef.current = 0;
    audioFinalizedRef.current = false;
    setError(null);
    const mediaDevices = typeof navigator !== "undefined" ? navigator.mediaDevices : undefined;
    if (!mediaDevices || typeof mediaDevices.getUserMedia !== "function") {
      setError("当前环境不支持麦克风录音。");
      return;
    }
    try {
      const media = await mediaDevices.getUserMedia({ audio: true });
      if (runId !== runIdRef.current || settledRef.current) {
        stopStreamTracks(media);
        return;
      }
      streamRef.current = media;
      setStream(media);
      startRecordingTimer(audioOptions.maxDurationSec);
      if (typeof MediaRecorder !== "undefined") {
        let recorder: MediaRecorder;
        try {
          recorder = new MediaRecorder(media);
        } catch {
          startWavFallback(media, runId);
          return;
        }
        recorderRef.current = recorder;
        chunksRef.current = [];
        recorder.ondataavailable = (event: BlobEvent) => {
          if (event.data && event.data.size > 0) chunksRef.current.push(event.data);
        };
        recorder.onstop = () => {
          if (runId !== runIdRef.current || settledRef.current) return;
          finalizeAudioRecording();
        };
        recorder.onerror = () => {
          if (runId !== runIdRef.current || settledRef.current) return;
          setError("录音过程中出现错误，请重试。");
          stopAudioRecording();
        };
        try {
          recorder.start();
        } catch {
          stopRecorderSilently();
          chunksRef.current = [];
          startWavFallback(media, runId);
          return;
        }
        setAudioStage("recording");
        return;
      }
      startWavFallback(media, runId);
    } catch {
      clearTimer();
      if (runId === runIdRef.current && !settledRef.current) {
        setError("无法打开麦克风，请检查系统或浏览器权限。");
      }
    }
  }

  function retakeAudio() {
    revokeAudioPreview();
    setAudioPreview(null);
    setError(null);
    void startAudioRecording();
  }

  function confirmAudio() {
    const preview = audioPreviewRef.current;
    if (!preview || settledRef.current) return;
    settledRef.current = true;
    const bytes = new Uint8Array(preview.bytes);
    const name = preview.mimeType.includes("wav")
      ? "clip.wav"
      : preview.mimeType.includes("mp4")
        ? "clip.m4a"
        : "clip.webm";
    const result: MediaCaptureResult = {
      bytes,
      mimeType: preview.mimeType,
      name,
      durationMs: preview.durationMs,
    };
    cleanupMedia();
    setAudioPreview(null);
    setFinished(true);
    deliverRef.current?.(result);
  }

  function cancelCapture() {
    if (settledRef.current) return;
    settledRef.current = true;
    cleanupMedia();
    setFinished(true);
    setPhotoPreview(null);
    setAudioPreview(null);
    onCancelRef.current?.();
  }

  cancelRef.current = cancelCapture;
  launchRef.current = () => {
    if (captureKind === "photo") {
      void startCamera(photoOptions.facingMode);
    } else {
      void startAudioRecording();
    }
  };

  useEffect(() => {
    void captureKind;
    settledRef.current = false;
    disposedRef.current = false;
    audioFinalizedRef.current = false;
    if (open !== false) launchRef.current();
    const onVisibilityChange = () => {
      if (document.visibilityState === "hidden") cancelRef.current();
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => {
      document.removeEventListener("visibilitychange", onVisibilityChange);
      cleanupRef.current();
    };
  }, [open, captureKind]);

  useEffect(() => {
    if (open !== false) return;
    if (settledRef.current) return;
    settledRef.current = true;
    cleanupRef.current();
    setFinished(true);
    onCancelRef.current?.();
  }, [open]);

  useEffect(() => {
    void photoPreview;
    const video = videoRef.current;
    if (!video || !stream) return;
    try {
      (video as unknown as { srcObject: MediaStream | null }).srcObject = stream;
    } catch {
      /* Attachment is best-effort in environments without media elements. */
    }
    try {
      const started = video.play?.();
      if (started && typeof started.catch === "function") void started.catch(() => {});
    } catch {
      /* Playback starts when the element becomes ready. */
    }
    return () => {
      try {
        video.pause();
      } catch {
        /* Pause is best-effort. */
      }
      try {
        (video as unknown as { srcObject: MediaStream | null }).srcObject = null;
      } catch {
        /* Detach is best-effort. */
      }
    };
  }, [stream, photoPreview]);

  const isOpen = open !== false && !finished;
  if (!isOpen) return null;

  const photoLive = captureKind === "photo" && photoPreview === null;
  const audioPreviewing = captureKind === "audio" && audioPreview !== null;

  return (
    <Dialog
      open={isOpen}
      onOpenChange={(_, data) => {
        if (!data.open) cancelCapture();
      }}
    >
      <DialogSurface>
        <DialogBody>
          <DialogTitle>
            <span className="flex flex-wrap items-center gap-2">
              {captureKind === "photo" ? (
                <Camera width={18} height={18} />
              ) : (
                <Mic width={18} height={18} />
              )}
              <span>{captureKind === "photo" ? "拍摄照片" : "录制音频"}</span>
              <span className="text-sm font-medium text-muted-foreground">{appName}</span>
              {sandbox ? <Badge variant="outline">开发沙盒</Badge> : null}
            </span>
          </DialogTitle>
          <DialogContent>
            <div className="space-y-3 text-sm">
              <p className="text-xs text-muted-foreground">
                {captureKind === "photo"
                  ? `「${appName}」通过宿主相机拍摄一张照片；仅在你确认后交付，不保留长期相机权限。`
                  : `「${appName}」通过宿主麦克风录制一段音频；仅在你确认后交付，不保留长期麦克风权限。`}
              </p>
              {error ? (
                <MessageBar intent="error">
                  <MessageBarBody>{error}</MessageBarBody>
                </MessageBar>
              ) : null}

              {captureKind === "photo" ? (
                photoPreview ? (
                  <div className="space-y-2">
                    <img
                      src={photoPreview.url}
                      alt="拍摄预览"
                      className="max-h-64 w-full rounded-md border border-border object-contain"
                    />
                    <p className="text-xs text-muted-foreground">
                      已移除照片中的 EXIF 与设备定位元数据。
                    </p>
                  </div>
                ) : (
                  <div className="space-y-2">
                    <div className="overflow-hidden rounded-md border border-border bg-secondary">
                      <video
                        ref={videoRef}
                        muted
                        playsInline
                        autoPlay
                        aria-label="摄像头实时预览"
                        className="max-h-64 w-full object-cover"
                      />
                    </div>
                    <p className="text-xs text-muted-foreground">
                      摄像头指示灯仅在当前拍摄面板打开期间点亮。
                    </p>
                  </div>
                )
              ) : audioPreviewing && audioPreview ? (
                <div className="space-y-2">
                  <audio controls src={audioPreview.url} aria-label="录音预览" className="w-full">
                    <track kind="captions" />
                  </audio>
                  <p className="font-mono text-xs tabular-nums text-muted-foreground">
                    已录制 {formatDuration(audioPreview.durationMs)}
                  </p>
                </div>
              ) : (
                <div className="space-y-2 rounded-md border border-border bg-secondary p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="font-medium">
                      {audioStage === "recording" ? "正在录音" : "准备录音"}
                    </span>
                    <span className="font-mono tabular-nums">
                      {formatDuration(elapsedMs)} / {audioOptions.maxDurationSec} 秒
                    </span>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    达到 {audioOptions.maxDurationSec} 秒后自动停止录音。
                  </p>
                </div>
              )}
            </div>
          </DialogContent>
          <DialogActions>
            {captureKind === "photo" ? (
              photoPreview ? (
                <>
                  <Button type="button" variant="outline" onClick={retakePhoto}>
                    重拍
                  </Button>
                  <Button type="button" variant="outline" onClick={cancelCapture}>
                    取消
                  </Button>
                  <Button type="button" onClick={confirmPhoto}>
                    确认使用此照片
                  </Button>
                </>
              ) : (
                <>
                  <Button type="button" variant="outline" onClick={flipCamera}>
                    切换摄像头
                  </Button>
                  <Button type="button" variant="outline" onClick={cancelCapture}>
                    取消
                  </Button>
                  <Button
                    type="button"
                    disabled={photoBusy || (!!error && photoLive && !stream)}
                    onClick={() => void capturePhoto()}
                  >
                    {photoBusy ? "正在拍摄..." : "拍照"}
                  </Button>
                </>
              )
            ) : audioPreviewing ? (
              <>
                <Button type="button" variant="outline" onClick={retakeAudio}>
                  重录
                </Button>
                <Button type="button" variant="outline" onClick={cancelCapture}>
                  取消
                </Button>
                <Button type="button" onClick={confirmAudio}>
                  确认使用此录音
                </Button>
              </>
            ) : (
              <>
                <Button type="button" variant="outline" onClick={cancelCapture}>
                  取消
                </Button>
                <Button
                  type="button"
                  disabled={audioStage !== "recording"}
                  onClick={stopAudioRecording}
                >
                  停止录音
                </Button>
              </>
            )}
          </DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}

export default MediaCaptureModal;
