import { onSessionReset } from "@daydream/sdk/host";
import { subscribePermissionChanges } from "./PermissionLedger.js";

const CONTROL_CHARS = /[\p{Cc}]/u;
const EMOJI_PATTERN =
  /[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}]|\u20e3|\ufe0f/u;
const MAX_TITLE_LENGTH = 80;
const MAX_SUBTITLE_LENGTH = 120;
const MAX_POSITION_SEC = 86400;

export const ALLOWED_AUDIO_MIMES = [
  "audio/mpeg",
  "audio/ogg",
  "audio/wav",
  "audio/webm",
  "audio/mp4",
  "audio/aac",
] as const;
export type AudioMimeType = (typeof ALLOWED_AUDIO_MIMES)[number];
export const MAX_BACKGROUND_AUDIO_BYTES = 16 * 1048576;

export interface BackgroundAudioHostIdentity {
  userId: string;
  appKey: string;
  appSlug: string;
  appName: string;
  sandbox: boolean;
}

export interface SetBackgroundAudioHandleInput extends BackgroundAudioHostIdentity {
  sourceType: "handle";
  bytes: Uint8Array;
  mimeType?: string | null;
  fileName?: string | null;
  title: string;
  subtitle?: string | null;
  autoplay?: boolean;
  loop?: boolean;
}

export interface SetBackgroundAudioBlobInput extends BackgroundAudioHostIdentity {
  sourceType: "blob";
  blob: Blob;
  mimeType: string;
  title: string;
  subtitle?: string | null;
  autoplay?: boolean;
  loop?: boolean;
}

export type SetBackgroundAudioInput = SetBackgroundAudioHandleInput | SetBackgroundAudioBlobInput;

export interface BackgroundAudioSnapshot {
  active: boolean;
  playing: boolean;
  positionSec: number;
  durationSec: number;
  title: string | null;
  subtitle: string | null;
  userId: string | null;
  appKey: string | null;
  appSlug: string | null;
  appName: string | null;
  ownerUserId: string | null;
  ownerAppKey: string | null;
  ownerAppSlug: string | null;
  ownerAppName: string | null;
  sandbox: boolean;
  ended: boolean;
  stoppedReason: string | null;
  mimeType: string | null;
}

export interface BackgroundAudioStateEvent {
  type: "backgroundAudioState";
  appKey: string;
  userId: string;
  active: boolean;
  playing: boolean;
  positionSec: number;
  durationSec: number;
  title: string | null;
  subtitle: string | null;
  ended?: boolean;
  stoppedReason?: string;
}

export interface BackgroundAudioStatus {
  active: boolean;
  playing: boolean;
  durationSec: number;
  positionSec: number;
  title: string | null;
  subtitle: string | null;
}

export interface BackgroundAudioControlResult {
  playing: boolean;
  durationSec: number;
  positionSec: number;
  active: boolean;
}

export interface BackgroundAudioSetSourceResult {
  playing: boolean;
  durationSec: number;
  positionSec: number;
  title: string;
}

interface CodedError extends Error {
  code?: string;
  status?: number;
  retryable?: boolean;
  details?: Record<string, unknown>;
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

function sanitizeHostName(value: unknown, fallback: string): string {
  if (typeof value !== "string") return fallback;
  const cleaned = value
    .replace(/[\p{Cc}]/gu, "")
    .trim()
    .slice(0, 64);
  return cleaned.length > 0 ? cleaned : fallback;
}

function validateTitle(value: unknown): string {
  if (typeof value !== "string" || CONTROL_CHARS.test(value)) {
    throw validationError("音频标题无效");
  }
  const trimmed = value.trim();
  if (trimmed.length < 1 || trimmed.length > MAX_TITLE_LENGTH || EMOJI_PATTERN.test(trimmed)) {
    throw validationError("音频标题无效");
  }
  return trimmed;
}

function validateSubtitle(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string" || CONTROL_CHARS.test(value)) {
    throw validationError("音频副标题无效");
  }
  const trimmed = value.trim();
  if (trimmed.length > MAX_SUBTITLE_LENGTH || EMOJI_PATTERN.test(trimmed)) {
    throw validationError("音频副标题无效");
  }
  return trimmed.length > 0 ? trimmed : null;
}

export function isSupportedAudioMime(value: unknown): value is AudioMimeType {
  return typeof value === "string" && (ALLOWED_AUDIO_MIMES as readonly string[]).includes(value);
}

type AudioFamily = "mpeg" | "ogg" | "wav" | "webm" | "mp4" | "aac";

const FAMILY_MIME: Record<AudioFamily, AudioMimeType> = {
  mpeg: "audio/mpeg",
  ogg: "audio/ogg",
  wav: "audio/wav",
  webm: "audio/webm",
  mp4: "audio/mp4",
  aac: "audio/aac",
};

function detectAudioFamily(bytes: Uint8Array): AudioFamily | null {
  if (bytes.length >= 3 && bytes[0] === 0x49 && bytes[1] === 0x44 && bytes[2] === 0x33) {
    return "mpeg";
  }
  if (
    bytes.length >= 4 &&
    bytes[0] === 0x4f &&
    bytes[1] === 0x67 &&
    bytes[2] === 0x67 &&
    bytes[3] === 0x53
  ) {
    return "ogg";
  }
  if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x41 &&
    bytes[10] === 0x56 &&
    bytes[11] === 0x45
  ) {
    return "wav";
  }
  if (
    bytes.length >= 4 &&
    bytes[0] === 0x1a &&
    bytes[1] === 0x45 &&
    bytes[2] === 0xdf &&
    bytes[3] === 0xa3
  ) {
    return "webm";
  }
  if (
    bytes.length >= 8 &&
    bytes[4] === 0x66 &&
    bytes[5] === 0x74 &&
    bytes[6] === 0x79 &&
    bytes[7] === 0x70
  ) {
    return "mp4";
  }
  if (bytes.length >= 2 && bytes[0] === 0xff) {
    const second = bytes[1]!;
    if ((second & 0xe0) === 0xe0) {
      const layer = (second >> 1) & 0x03;
      if ((second & 0xf0) === 0xf0 && layer === 0) return "aac";
      return "mpeg";
    }
  }
  return null;
}

export function detectAudioMime(bytes: Uint8Array): AudioMimeType | null {
  const family = detectAudioFamily(bytes);
  return family ? FAMILY_MIME[family] : null;
}

export function verifyAudioBytes(
  declaredMime: string | null | undefined,
  bytes: Uint8Array,
): AudioMimeType {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0) {
    throw validationError("音频数据为空");
  }
  if (bytes.byteLength > MAX_BACKGROUND_AUDIO_BYTES) {
    throw validationError("音频数据超出大小上限");
  }
  const family = detectAudioFamily(bytes);
  if (!family) {
    throw validationError("音频文件头无效");
  }
  const declared = typeof declaredMime === "string" ? declaredMime.trim().toLowerCase() : "";
  if (declared.length > 0) {
    if (!isSupportedAudioMime(declared)) {
      throw validationError("音频类型不在允许范围内");
    }
    if (declared === "audio/mpeg") {
      if (family !== "mpeg" && family !== "aac") {
        throw validationError("音频文件头与声明类型不符");
      }
      return "audio/mpeg";
    }
    if (FAMILY_MIME[family] !== declared) {
      throw validationError("音频文件头与声明类型不符");
    }
    return declared;
  }
  return FAMILY_MIME[family];
}

function guessAudioMimeFromName(fileName: unknown): string | null {
  if (typeof fileName !== "string") return null;
  const lower = fileName.toLowerCase();
  if (lower.endsWith(".mp3")) return "audio/mpeg";
  if (lower.endsWith(".ogg") || lower.endsWith(".oga")) return "audio/ogg";
  if (lower.endsWith(".wav")) return "audio/wav";
  if (lower.endsWith(".webm")) return "audio/webm";
  if (lower.endsWith(".m4a") || lower.endsWith(".mp4")) return "audio/mp4";
  if (lower.endsWith(".aac")) return "audio/aac";
  return null;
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

function randomToken(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

// ---------------------------------------------------------------------------
// Engine state
// ---------------------------------------------------------------------------

interface ActiveOwner extends BackgroundAudioHostIdentity {
  title: string;
  subtitle: string | null;
  loop: boolean;
  mimeType: AudioMimeType;
  objectUrl: string | null;
  usingObjectUrl: boolean;
  token: string;
}

interface MediaSessionLike {
  metadata: unknown;
  playbackState?: string;
}

function initialSnapshot(): BackgroundAudioSnapshot {
  return {
    active: false,
    playing: false,
    positionSec: 0,
    durationSec: 0,
    title: null,
    subtitle: null,
    userId: null,
    appKey: null,
    appSlug: null,
    appName: null,
    ownerUserId: null,
    ownerAppKey: null,
    ownerAppSlug: null,
    ownerAppName: null,
    sandbox: false,
    ended: false,
    stoppedReason: null,
    mimeType: null,
  };
}

let owner: ActiveOwner | null = null;
let audioElement: HTMLAudioElement | null = null;
let audioEventsBound = false;
let snapshot: BackgroundAudioSnapshot = initialSnapshot();
const snapshotListeners = new Set<() => void>();
const stateListeners = new Set<(event: BackgroundAudioStateEvent) => void>();

function updateSnapshot(patch: Partial<BackgroundAudioSnapshot>): void {
  snapshot = { ...snapshot, ...patch };
  for (const listener of Array.from(snapshotListeners)) {
    try {
      listener();
    } catch {
      /* A broken subscriber must not block other subscribers. */
    }
  }
}

export function getBackgroundAudioSnapshot(): BackgroundAudioSnapshot {
  return snapshot;
}

export function subscribeBackgroundAudio(listener: () => void): () => void {
  snapshotListeners.add(listener);
  return () => {
    snapshotListeners.delete(listener);
  };
}

export function subscribeBackgroundAudioState(
  listener: (event: BackgroundAudioStateEvent) => void,
): () => void {
  stateListeners.add(listener);
  return () => {
    stateListeners.delete(listener);
  };
}

export const onBackgroundAudioStateChange = subscribeBackgroundAudioState;

function emitStateEvent(
  identity: { userId: string; appKey: string },
  extra?: { ended?: boolean; stoppedReason?: string },
): void {
  const event: BackgroundAudioStateEvent = {
    type: "backgroundAudioState",
    appKey: identity.appKey,
    userId: identity.userId,
    active: snapshot.active,
    playing: snapshot.playing,
    positionSec: snapshot.positionSec,
    durationSec: snapshot.durationSec,
    title: snapshot.title,
    subtitle: snapshot.subtitle,
  };
  if (extra?.ended === true) event.ended = true;
  if (extra?.stoppedReason) event.stoppedReason = extra.stoppedReason;
  for (const listener of Array.from(stateListeners)) {
    try {
      listener(event);
    } catch {
      /* A broken subscriber must not block other subscribers. */
    }
  }
}

function mediaSessionValue(): MediaSessionLike | null {
  if (typeof navigator === "undefined") return null;
  const candidate = (navigator as unknown as { mediaSession?: unknown }).mediaSession;
  return candidate && typeof candidate === "object" ? (candidate as MediaSessionLike) : null;
}

function updateMediaSessionMetadata(current: ActiveOwner): void {
  const session = mediaSessionValue();
  if (!session) return;
  try {
    const metadata =
      typeof MediaMetadata !== "undefined"
        ? new MediaMetadata({
            title: current.title,
            artist: current.appName,
            album: current.subtitle ?? current.appName,
          })
        : ({
            title: current.title,
            artist: current.appName,
            album: current.subtitle ?? current.appName,
          } as unknown as MediaMetadata);
    session.metadata = metadata;
    try {
      session.playbackState = "playing";
    } catch {
      /* Playback state is optional. */
    }
  } catch {
    /* Media session support is optional. */
  }
}

function clearMediaSession(): void {
  const session = mediaSessionValue();
  if (!session) return;
  try {
    session.metadata = null;
    try {
      session.playbackState = "none";
    } catch {
      /* Playback state is optional. */
    }
  } catch {
    /* Media session support is optional. */
  }
}

function setMediaSessionPlaybackState(state: "playing" | "paused" | "none"): void {
  const session = mediaSessionValue();
  if (!session) return;
  try {
    session.playbackState = state;
  } catch {
    /* Playback state is optional. */
  }
}

function readDuration(): number {
  if (!audioElement) return snapshot.durationSec;
  const duration = audioElement.duration;
  if (typeof duration === "number" && Number.isFinite(duration) && duration >= 0) {
    return duration;
  }
  return snapshot.durationSec;
}

function readPosition(): number {
  if (!audioElement) return snapshot.positionSec;
  const position = audioElement.currentTime;
  if (typeof position === "number" && Number.isFinite(position) && position >= 0) {
    return position;
  }
  return snapshot.positionSec;
}

function handleAudioEnded(): void {
  const current = owner;
  if (!current) return;
  if (current.loop) return;
  const duration = readDuration();
  updateSnapshot({
    active: false,
    playing: false,
    ended: true,
    positionSec: duration,
    durationSec: duration,
  });
  setMediaSessionPlaybackState("paused");
  emitStateEvent(current, { ended: true });
}

function bindAudioEvents(element: HTMLAudioElement): void {
  if (audioEventsBound) return;
  audioEventsBound = true;
  try {
    element.addEventListener("loadedmetadata", () => {
      const duration = readDuration();
      if (duration !== snapshot.durationSec) updateSnapshot({ durationSec: duration });
    });
    element.addEventListener("durationchange", () => {
      const duration = readDuration();
      if (duration !== snapshot.durationSec) updateSnapshot({ durationSec: duration });
    });
    element.addEventListener("timeupdate", () => {
      const current = owner;
      if (!current) return;
      const position = readPosition();
      if (position === snapshot.positionSec) return;
      updateSnapshot({ positionSec: position });
      if (snapshot.active) emitStateEvent(current);
    });
    element.addEventListener("ended", () => handleAudioEnded());
    element.addEventListener("error", () => {
      const current = owner;
      if (!current) return;
      updateSnapshot({ playing: false });
      emitStateEvent(current);
    });
  } catch {
    /* Media element events are best-effort. */
  }
}

function getAudioElement(): HTMLAudioElement | null {
  if (audioElement) return audioElement;
  try {
    if (typeof Audio === "function") {
      audioElement = new Audio();
    }
  } catch {
    audioElement = null;
  }
  if (
    !audioElement &&
    typeof document !== "undefined" &&
    typeof document.createElement === "function"
  ) {
    try {
      audioElement = document.createElement("audio");
    } catch {
      audioElement = null;
    }
  }
  if (!audioElement) return null;
  try {
    audioElement.preload = "auto";
  } catch {
    /* Preload hint is optional. */
  }
  bindAudioEvents(audioElement);
  return audioElement;
}

function revokeObjectUrl(objectUrl: string | null, usingRealUrl: boolean): void {
  if (!objectUrl || !usingRealUrl) return;
  try {
    if (typeof URL !== "undefined" && typeof URL.revokeObjectURL === "function") {
      URL.revokeObjectURL(objectUrl);
    }
  } catch {
    /* Revocation is best-effort. */
  }
}

function stopInternal(reason?: string): void {
  const current = owner;
  const previous = snapshot;
  if (!current && !previous.active) {
    if (previous.playing || previous.title !== null || previous.stoppedReason !== reason) {
      updateSnapshot(initialSnapshot());
    }
    return;
  }
  if (audioElement) {
    try {
      audioElement.pause();
    } catch {
      /* Ignore media element teardown failures. */
    }
    try {
      audioElement.removeAttribute("src");
    } catch {
      /* Ignore media element teardown failures. */
    }
  }
  if (current) revokeObjectUrl(current.objectUrl, current.usingObjectUrl);
  clearMediaSession();
  owner = null;
  updateSnapshot({
    active: false,
    playing: false,
    positionSec: 0,
    durationSec: 0,
    title: null,
    subtitle: null,
    userId: null,
    appKey: null,
    appSlug: null,
    appName: null,
    ownerUserId: null,
    ownerAppKey: null,
    ownerAppSlug: null,
    ownerAppName: null,
    sandbox: false,
    ended: false,
    stoppedReason: reason ?? null,
    mimeType: null,
  });
  if (current) {
    emitStateEvent(current, reason ? { stoppedReason: reason } : undefined);
  }
}

function startPlayback(): void {
  const current = owner;
  if (!current) return;
  const wasEnded = snapshot.ended;
  updateSnapshot({
    active: true,
    playing: true,
    ended: false,
    stoppedReason: null,
    ...(wasEnded ? { positionSec: 0 } : {}),
  });
  const element = getAudioElement();
  if (element) {
    try {
      element.loop = current.loop;
      if (wasEnded) element.currentTime = 0;
    } catch {
      /* Ignore media element property failures. */
    }
    try {
      const result = element.play();
      if (result && typeof (result as Promise<void>).then === "function") {
        void (result as Promise<void>).catch(() => {
          /* Autoplay or unsupported playback stays silent; logical state remains authoritative. */
        });
      }
    } catch {
      /* Logical playback state remains active when the platform cannot start audio. */
    }
  }
  updateMediaSessionMetadata(current);
  setMediaSessionPlaybackState("playing");
  emitStateEvent(current);
}

function pauseInternal(): void {
  const current = owner;
  if (!current) return;
  if (audioElement) {
    try {
      audioElement.pause();
    } catch {
      /* Ignore media element pause failures. */
    }
  }
  updateSnapshot({ playing: false });
  setMediaSessionPlaybackState("paused");
  emitStateEvent(current);
}

function controlResult(): BackgroundAudioControlResult {
  return {
    playing: snapshot.playing,
    durationSec: snapshot.durationSec,
    positionSec: snapshot.positionSec,
    active: snapshot.active,
  };
}

function applySeek(positionSec: number): void {
  const clamped = Math.max(0, Math.min(MAX_POSITION_SEC, positionSec));
  if (audioElement) {
    try {
      audioElement.currentTime = clamped;
    } catch {
      /* Ignore media element seek failures. */
    }
  }
  updateSnapshot({ positionSec: clamped, ended: false });
  if (owner) emitStateEvent(owner);
}

export async function setBackgroundAudioSource(
  input: SetBackgroundAudioInput,
): Promise<BackgroundAudioSetSourceResult> {
  if (!input || typeof input !== "object") {
    throw validationError("音频来源无效");
  }
  if (
    typeof input.userId !== "string" ||
    typeof input.appKey !== "string" ||
    typeof input.appSlug !== "string"
  ) {
    throw validationError("音频来源身份无效");
  }
  const title = validateTitle(input.title);
  const subtitle = validateSubtitle(input.subtitle);
  const appName = sanitizeHostName(input.appName, sanitizeHostName(input.appSlug, "小程序"));
  const autoplay = input.autoplay !== false;
  const loop = input.loop === true;
  let copiedBytes: Uint8Array;
  let verifiedMime: AudioMimeType;
  if (input.sourceType === "handle") {
    const raw = input.bytes;
    if (!(raw instanceof Uint8Array) || raw.byteLength === 0) {
      throw validationError("音频句柄内容为空");
    }
    if (raw.byteLength > MAX_BACKGROUND_AUDIO_BYTES) {
      throw validationError("音频句柄内容超出大小上限");
    }
    copiedBytes = new Uint8Array(raw.byteLength);
    copiedBytes.set(raw);
    let declaredMime: string | null = null;
    if (typeof input.mimeType === "string" && isSupportedAudioMime(input.mimeType)) {
      declaredMime = input.mimeType;
    } else {
      const guessed = guessAudioMimeFromName(input.fileName);
      if (guessed && isSupportedAudioMime(guessed)) declaredMime = guessed;
    }
    verifiedMime = verifyAudioBytes(declaredMime, copiedBytes);
  } else if (input.sourceType === "blob") {
    if (typeof Blob === "undefined" || !(input.blob instanceof Blob)) {
      throw validationError("音频数据无效");
    }
    if (input.blob.size <= 0 || input.blob.size > MAX_BACKGROUND_AUDIO_BYTES) {
      throw validationError("音频数据超出大小上限");
    }
    if (!isSupportedAudioMime(input.mimeType)) {
      throw validationError("音频类型不在允许范围内");
    }
    let blobBytes: Uint8Array;
    try {
      blobBytes = await readBlobBytes(input.blob);
    } catch {
      throw validationError("音频数据读取失败");
    }
    if (blobBytes.byteLength <= 0 || blobBytes.byteLength > MAX_BACKGROUND_AUDIO_BYTES) {
      throw validationError("音频数据超出大小上限");
    }
    copiedBytes = new Uint8Array(blobBytes.byteLength);
    copiedBytes.set(blobBytes);
    verifiedMime = verifyAudioBytes(input.mimeType, copiedBytes);
  } else {
    throw validationError("音频来源类型无效");
  }
  const hostBlob = new Blob([toArrayBuffer(copiedBytes)], { type: verifiedMime });
  let objectUrl: string | null = null;
  let usingObjectUrl = false;
  try {
    if (typeof URL !== "undefined" && typeof URL.createObjectURL === "function") {
      objectUrl = URL.createObjectURL(hostBlob);
      usingObjectUrl = true;
    }
  } catch {
    objectUrl = null;
    usingObjectUrl = false;
  }
  if (!objectUrl) objectUrl = `blob:daydream-host/${randomToken()}`;
  if (owner || snapshot.active) stopInternal("replaced");
  const nextOwner: ActiveOwner = {
    userId: input.userId,
    appKey: input.appKey,
    appSlug: input.appSlug,
    appName,
    sandbox: input.sandbox === true,
    title,
    subtitle,
    loop,
    mimeType: verifiedMime,
    objectUrl,
    usingObjectUrl,
    token: randomToken(),
  };
  owner = nextOwner;
  const element = getAudioElement();
  if (element) {
    try {
      element.src = objectUrl;
      element.loop = loop;
      element.currentTime = 0;
    } catch {
      /* Media element source assignment is optional in test environments. */
    }
  }
  updateSnapshot({
    active: true,
    playing: false,
    positionSec: 0,
    durationSec: readDuration(),
    title,
    subtitle,
    userId: nextOwner.userId,
    appKey: nextOwner.appKey,
    appSlug: nextOwner.appSlug,
    appName: nextOwner.appName,
    ownerUserId: nextOwner.userId,
    ownerAppKey: nextOwner.appKey,
    ownerAppSlug: nextOwner.appSlug,
    ownerAppName: nextOwner.appName,
    sandbox: nextOwner.sandbox,
    ended: false,
    stoppedReason: null,
    mimeType: verifiedMime,
  });
  updateMediaSessionMetadata(nextOwner);
  if (autoplay) {
    startPlayback();
  } else {
    setMediaSessionPlaybackState("paused");
    emitStateEvent(nextOwner);
  }
  return {
    playing: snapshot.playing,
    durationSec: snapshot.durationSec,
    positionSec: snapshot.positionSec,
    title,
  };
}

export const setBackgroundAudioFromHandle = (
  input: Omit<SetBackgroundAudioHandleInput, "sourceType">,
): Promise<BackgroundAudioSetSourceResult> =>
  setBackgroundAudioSource({ ...input, sourceType: "handle" });

export const setBackgroundAudioFromBlob = (
  input: Omit<SetBackgroundAudioBlobInput, "sourceType">,
): Promise<BackgroundAudioSetSourceResult> =>
  setBackgroundAudioSource({ ...input, sourceType: "blob" });

export async function playBackgroundAudio(): Promise<BackgroundAudioControlResult> {
  if (!owner) {
    throw validationError("尚未加载后台音频");
  }
  startPlayback();
  return {
    playing: snapshot.playing,
    durationSec: snapshot.durationSec,
    positionSec: snapshot.positionSec,
    active: snapshot.active,
  };
}

export async function pauseBackgroundAudio(): Promise<BackgroundAudioControlResult> {
  if (owner) pauseInternal();
  return controlResult();
}

export async function stopBackgroundAudio(reason?: string): Promise<BackgroundAudioControlResult> {
  stopInternal(reason);
  return controlResult();
}

export async function seekBackgroundAudio(
  positionSec: number,
): Promise<BackgroundAudioControlResult> {
  if (typeof positionSec !== "number" || !Number.isFinite(positionSec)) {
    throw validationError("播放位置无效");
  }
  if (positionSec < 0 || positionSec > MAX_POSITION_SEC) {
    throw validationError("播放位置无效");
  }
  if (!owner) {
    throw validationError("尚未加载后台音频");
  }
  applySeek(positionSec);
  return controlResult();
}

export async function controlBackgroundAudio(input: {
  userId: string;
  appKey: string;
  action: "play" | "pause" | "stop" | "seek";
  positionSec?: number;
}): Promise<BackgroundAudioControlResult> {
  if (!input || typeof input !== "object") throw validationError("音频控制参数无效");
  const action = input.action;
  if (action !== "play" && action !== "pause" && action !== "stop" && action !== "seek") {
    throw validationError("音频控制动作无效");
  }
  if (
    input.positionSec !== undefined &&
    (typeof input.positionSec !== "number" ||
      !Number.isFinite(input.positionSec) ||
      input.positionSec < 0 ||
      input.positionSec > MAX_POSITION_SEC)
  ) {
    throw validationError("播放位置无效");
  }
  if (action === "seek" && input.positionSec === undefined) {
    throw validationError("播放位置无效");
  }
  const matches = !!owner && owner.userId === input.userId && owner.appKey === input.appKey;
  if (!matches) {
    if (action === "play" || action === "seek") {
      throw validationError("尚未加载后台音频");
    }
    return {
      playing: false,
      durationSec: 0,
      positionSec: 0,
      active: false,
    };
  }
  if (action === "play") {
    startPlayback();
  } else if (action === "pause") {
    pauseInternal();
  } else if (action === "stop") {
    stopInternal();
  } else if (input.positionSec !== undefined) {
    applySeek(input.positionSec);
  }
  return controlResult();
}

export function getBackgroundAudioStatus(userId?: string, appKey?: string): BackgroundAudioStatus {
  const matches =
    userId === undefined ||
    appKey === undefined ||
    (!!owner && owner.userId === userId && owner.appKey === appKey);
  if (!matches) {
    return {
      active: false,
      playing: false,
      durationSec: 0,
      positionSec: 0,
      title: null,
      subtitle: null,
    };
  }
  return {
    active: snapshot.active,
    playing: snapshot.playing,
    durationSec: snapshot.durationSec,
    positionSec: snapshot.positionSec,
    title: snapshot.title,
    subtitle: snapshot.subtitle,
  };
}

export function stopBackgroundAudioForApp(
  userId: string,
  appKey: string,
  reason = "stopped",
): void {
  if (owner && owner.userId === userId && owner.appKey === appKey) {
    stopInternal(reason);
  }
}

export function clearBackgroundAudio(reason = "cleared"): void {
  stopInternal(reason);
}

subscribePermissionChanges((event) => {
  const current = owner;
  if (!current) return;
  if (event.userId !== current.userId || event.appKey !== current.appKey) return;
  if (event.kind === "updated") {
    if (
      event.permission === "audio.background" &&
      event.status !== undefined &&
      !event.status.granted
    ) {
      stopInternal("permission_revoked");
    }
    return;
  }
  if (event.kind === "reset" || event.kind === "sandbox_wiped") {
    stopInternal(event.kind === "sandbox_wiped" ? "sandbox_wiped" : "permission_reset");
  }
});

onSessionReset(() => {
  stopInternal("session_reset");
});

export const play = playBackgroundAudio;
export const pause = pauseBackgroundAudio;
export const stop = stopBackgroundAudio;
export const seek = seekBackgroundAudio;
export const setSource = setBackgroundAudioSource;
export const getBackgroundAudioState = getBackgroundAudioSnapshot;
