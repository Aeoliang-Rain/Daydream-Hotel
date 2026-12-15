import type { LocationPermissionLevel, PermissionId } from "@daydream/contracts";
import { currentSession, onSessionReset } from "@daydream/sdk/host";
import { toast } from "@daydream/ui";
import { appendAudit, hostInstanceId, subscribePermissionChanges } from "./PermissionLedger.js";

const CONTROL_CHARS = /[\p{Cc}]/gu;
const CONTROL_CHAR_TEST = /[\p{Cc}]/u;
const EMOJI_PATTERN =
  /[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}]|\u20e3|\ufe0f/u;
const UUID_PATTERN =
  /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const NOTIFICATION_TAG_PATTERN = /^[A-Za-z0-9_-]{1,32}$/;
const MAX_CLIPBOARD_BYTES = 65536;
const NOTIFICATION_RATE_LIMIT = 5;
const NOTIFICATION_RATE_WINDOW_MS = 10 * 60 * 1000;
const MAX_SCHEDULED_NOTIFICATIONS = 8;
const MIN_NOTIFICATION_DELAY_MS = 1000;
const MAX_NOTIFICATION_DELAY_MS = 86400000;
const HAPTIC_RATE_LIMIT = 4;
const HAPTIC_RATE_WINDOW_MS = 1000;
const HAPTIC_KINDS = ["light", "medium", "heavy", "success", "warning", "error"] as const;
const MAX_COARSE_LAT_STEP = 0.03;
const COARSE_OFFSET_FRACTION = 0.35;
const COARSE_ACCURACY_METERS = 3000;

export type HapticKind = (typeof HAPTIC_KINDS)[number];

interface CodedError extends Error {
  code?: string;
  status?: number;
  retryAfterSeconds?: number;
  retryAfterMs?: number;
  retryable?: boolean;
  details?: Record<string, unknown>;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function codedError(
  code: string,
  message: string,
  options: {
    status?: number;
    retryAfterSeconds?: number;
    retryAfterMs?: number;
    retryable?: boolean;
    details?: Record<string, unknown>;
  } = {},
): CodedError {
  const error = Error(message) as CodedError;
  error.code = code;
  if (options.status !== undefined) error.status = options.status;
  if (options.retryAfterSeconds !== undefined) error.retryAfterSeconds = options.retryAfterSeconds;
  if (options.retryAfterMs !== undefined) error.retryAfterMs = options.retryAfterMs;
  if (options.retryable !== undefined) error.retryable = options.retryable;
  if (options.details !== undefined) error.details = options.details;
  return error;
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

function sanitizeAppName(value: unknown): string {
  if (typeof value !== "string") return "小程序";
  const cleaned = value.replace(CONTROL_CHARS, "").trim().slice(0, 64);
  return cleaned.length > 0 ? cleaned : "小程序";
}

function requireDisplayText(value: unknown, maxLength: number, label: string): string {
  if (typeof value !== "string") {
    throw codedError("VALIDATION_FAILED", `${label}无效`, { status: 400, retryable: false });
  }
  if (CONTROL_CHAR_TEST.test(value)) {
    throw codedError("VALIDATION_FAILED", `${label}包含非法字符`, {
      status: 400,
      retryable: false,
    });
  }
  const trimmed = value.trim();
  if (trimmed.length < 1 || trimmed.length > maxLength || EMOJI_PATTERN.test(trimmed)) {
    throw codedError("VALIDATION_FAILED", `${label}无效`, { status: 400, retryable: false });
  }
  return trimmed;
}

function readNotificationTag(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string" || !NOTIFICATION_TAG_PATTERN.test(value)) {
    throw codedError("VALIDATION_FAILED", "通知标签无效", { status: 400, retryable: false });
  }
  return value;
}

function truncateUtf8(value: string, maxBytes: number): string {
  const encoder = new TextEncoder();
  let bytes = 0;
  let result = "";
  for (const character of value) {
    const size = encoder.encode(character).byteLength;
    if (bytes + size > maxBytes) break;
    bytes += size;
    result += character;
  }
  return result;
}

function recordExtensionAudit(
  options: {
    userId?: string;
    appKey?: string;
    onAudit?: (entry: {
      permission: PermissionId;
      action: string;
      outcome: string;
      detail?: string | null;
    }) => void;
  },
  permission: PermissionId,
  action: string,
  outcome: string,
  detail?: string | null,
): void {
  const entry = {
    permission,
    action,
    outcome,
    ...(detail !== undefined ? { detail } : {}),
  };
  try {
    options.onAudit?.(entry);
  } catch {
    /* Audit callbacks must never break the host operation. */
  }
  if (options.userId && options.appKey) {
    void appendAudit(options.userId, options.appKey, entry).catch(() => {});
  }
}

// ---------------------------------------------------------------------------
// Clipboard read
// ---------------------------------------------------------------------------

export interface ClipboardReadOptions {
  userId?: string;
  appKey?: string;
  appName: string;
  requestHostAction?: (payload: { kind: "clipboardRead" }) => Promise<{
    kind: "clipboardRead";
    text: string;
  } | null>;
  onAudit?: (entry: {
    permission: PermissionId;
    action: string;
    outcome: string;
    detail?: string | null;
  }) => void;
}

export async function readClipboardText(options: ClipboardReadOptions): Promise<{ text: string }> {
  const appName = sanitizeAppName(options.appName);
  let text: string | null = null;
  const clipboard = typeof navigator !== "undefined" ? navigator.clipboard : undefined;
  const focused =
    typeof document === "undefined" ||
    typeof document.hasFocus !== "function" ||
    document.hasFocus();
  if (focused && clipboard && typeof clipboard.readText === "function") {
    try {
      const value = await clipboard.readText();
      if (typeof value === "string") text = value;
    } catch {
      text = null;
    }
  }
  if (text === null) {
    if (!options.requestHostAction) {
      recordExtensionAudit(options, "clipboard.read", "read", "unavailable");
      throw codedError("PERMISSION_DENIED_BY_USER", "无法读取剪贴板", {
        status: 403,
        retryable: false,
      });
    }
    let result: { kind: "clipboardRead"; text: string } | null = null;
    try {
      result = await options.requestHostAction({ kind: "clipboardRead" });
    } catch (cause) {
      if (cause instanceof Error && (cause as CodedError).code === "USER_GESTURE_REQUIRED") {
        throw cause;
      }
      result = null;
    }
    if (!result || result.kind !== "clipboardRead" || typeof result.text !== "string") {
      recordExtensionAudit(options, "clipboard.read", "read", "cancelled");
      throw codedError("PERMISSION_DENIED_BY_USER", "用户已取消读取剪贴板", {
        status: 403,
        retryable: false,
      });
    }
    text = result.text;
  }
  const resolvedText = text ?? "";
  const truncated = truncateUtf8(resolvedText, MAX_CLIPBOARD_BYTES);
  const bytes = new TextEncoder().encode(truncated).byteLength;
  try {
    toast.info(`「${appName}」读取了剪贴板`);
  } catch {
    /* Toasts are a best-effort host affordance. */
  }
  recordExtensionAudit(options, "clipboard.read", "read", "allowed", `bytes:${bytes}`);
  return { text: truncated };
}

export const readClipboard = readClipboardText;
export { readClipboardText as clipboardRead };

// ---------------------------------------------------------------------------
// Notifications
// ---------------------------------------------------------------------------

export interface NotificationHostContext {
  userId: string;
  appKey: string;
  appName: string;
  onAudit?: (entry: {
    permission: PermissionId;
    action: string;
    outcome: string;
    detail?: string | null;
  }) => void;
}

export interface SendNotificationInput extends NotificationHostContext {
  title: string;
  body: string;
  tag?: string | null;
}

export interface ScheduleNotificationInput extends NotificationHostContext {
  title: string;
  body: string;
  delayMs: number;
  tag?: string | null;
}

export interface CancelNotificationInput {
  userId: string;
  appKey: string;
  id?: string;
  all?: boolean;
}

export interface ScheduledNotificationItem {
  id: string;
  title: string;
  body: string;
  fireAt: string;
  tag: string | null;
}

interface ScheduledNotificationRecord {
  id: string;
  userId: string;
  appKey: string;
  title: string;
  body: string;
  tag: string | null;
  fireAt: string;
  fireAtMs: number;
  timer: ReturnType<typeof setTimeout>;
}

const notificationRateTimestamps = new Map<string, number[]>();
const scheduledNotifications = new Map<string, Map<string, ScheduledNotificationRecord>>();

function hostKey(userId: string, appKey: string): string {
  return `${hostInstanceId()}\0${userId}\0${appKey}`;
}

function prefixNotificationTitle(appName: string, title: string): string {
  return `[${sanitizeAppName(appName)}] ${title}`;
}

function enforceNotificationRate(userId: string, appKey: string): void {
  const key = hostKey(userId, appKey);
  const now = Date.now();
  const stamps = (notificationRateTimestamps.get(key) ?? []).filter(
    (timestamp) => now - timestamp < NOTIFICATION_RATE_WINDOW_MS,
  );
  if (stamps.length >= NOTIFICATION_RATE_LIMIT) {
    const oldest = stamps[0] ?? now;
    const retryAfterMs = Math.max(1, oldest + NOTIFICATION_RATE_WINDOW_MS - now);
    notificationRateTimestamps.set(key, stamps);
    throw codedError("NOTIFICATION_RATE_LIMITED", "通知发送频率超出上限", {
      status: 429,
      retryable: true,
      retryAfterSeconds: Math.max(1, Math.ceil(retryAfterMs / 1000)),
      retryAfterMs,
    });
  }
  stamps.push(now);
  notificationRateTimestamps.set(key, stamps);
}

function deliverNotification(title: string, body: string, tag: string | null): "system" | "in_app" {
  try {
    if (
      typeof Notification !== "undefined" &&
      typeof Notification === "function" &&
      Notification.permission === "granted"
    ) {
      new Notification(title, {
        body,
        ...(tag ? { tag } : {}),
      });
      return "system";
    }
  } catch {
    /* Fall back to the in-app toast when the platform notification fails. */
  }
  try {
    toast.info(`${title}：${body}`);
  } catch {
    /* Toasts are a best-effort host affordance. */
  }
  return "in_app";
}

export async function sendNotification(
  input: SendNotificationInput,
): Promise<{ id: string; deliveredVia: "system" | "in_app" }> {
  const title = requireDisplayText(input.title, 80, "通知标题");
  const body = requireDisplayText(input.body, 200, "通知内容");
  const tag = readNotificationTag(input.tag);
  enforceNotificationRate(input.userId, input.appKey);
  const id = randomUuid();
  const prefixed = prefixNotificationTitle(input.appName, title);
  const deliveredVia = deliverNotification(prefixed, body, tag);
  recordExtensionAudit(
    input,
    "notifications",
    "send",
    deliveredVia === "system" ? "system" : "in_app",
    tag ? `tag:${tag}` : null,
  );
  return { id, deliveredVia };
}

function fireScheduledNotification(userId: string, appKey: string, id: string): void {
  const key = hostKey(userId, appKey);
  const bucket = scheduledNotifications.get(key);
  const record = bucket?.get(id);
  if (!bucket || !record) return;
  bucket.delete(id);
  if (bucket.size === 0) scheduledNotifications.delete(key);
  try {
    clearTimeout(record.timer);
  } catch {
    /* Timer may already have fired. */
  }
  deliverNotification(record.title, record.body, record.tag);
}

export async function scheduleNotification(
  input: ScheduleNotificationInput,
): Promise<{ id: string; fireAt: string }> {
  const title = requireDisplayText(input.title, 80, "通知标题");
  const body = requireDisplayText(input.body, 200, "通知内容");
  const tag = readNotificationTag(input.tag);
  if (
    typeof input.delayMs !== "number" ||
    !Number.isInteger(input.delayMs) ||
    input.delayMs < MIN_NOTIFICATION_DELAY_MS ||
    input.delayMs > MAX_NOTIFICATION_DELAY_MS
  ) {
    throw codedError("VALIDATION_FAILED", "通知延迟时间无效", {
      status: 400,
      retryable: false,
    });
  }
  const key = hostKey(input.userId, input.appKey);
  let bucket = scheduledNotifications.get(key);
  if (!bucket) {
    bucket = new Map();
    scheduledNotifications.set(key, bucket);
  }
  if (bucket.size >= MAX_SCHEDULED_NOTIFICATIONS) {
    throw codedError("NOTIFICATION_RATE_LIMITED", "待触发定时通知数量已达上限", {
      status: 429,
      retryable: true,
      retryAfterSeconds: 60,
      retryAfterMs: 60000,
    });
  }
  const id = randomUuid();
  const fireAtMs = Date.now() + input.delayMs;
  const fireAt = new Date(fireAtMs).toISOString();
  const prefixed = prefixNotificationTitle(input.appName, title);
  const timer = setTimeout(() => {
    fireScheduledNotification(input.userId, input.appKey, id);
  }, input.delayMs);
  const record: ScheduledNotificationRecord = {
    id,
    userId: input.userId,
    appKey: input.appKey,
    title: prefixed,
    body,
    tag,
    fireAt,
    fireAtMs,
    timer,
  };
  const unrefable = timer as unknown as { unref?: () => void };
  try {
    unrefable.unref?.();
  } catch {
    /* Browser timers have no unref. */
  }
  bucket.set(id, record);
  recordExtensionAudit(input, "notifications", "schedule", "scheduled", `delayMs:${input.delayMs}`);
  return { id, fireAt };
}

function clearScheduledBucket(bucket: Map<string, ScheduledNotificationRecord>): number {
  let count = 0;
  for (const record of bucket.values()) {
    try {
      clearTimeout(record.timer);
    } catch {
      /* Ignore timers that already fired. */
    }
    count += 1;
  }
  bucket.clear();
  return count;
}

export async function cancelNotification(
  input: CancelNotificationInput,
): Promise<{ cancelledCount: number }> {
  if (input.all !== undefined && typeof input.all !== "boolean") {
    throw codedError("VALIDATION_FAILED", "取消参数无效", { status: 400, retryable: false });
  }
  const key = hostKey(input.userId, input.appKey);
  const bucket = scheduledNotifications.get(key);
  if (input.all === true) {
    if (!bucket) return { cancelledCount: 0 };
    const cancelledCount = clearScheduledBucket(bucket);
    scheduledNotifications.delete(key);
    return { cancelledCount };
  }
  if (input.id !== undefined) {
    if (typeof input.id !== "string" || !UUID_PATTERN.test(input.id)) {
      throw codedError("VALIDATION_FAILED", "通知标识无效", { status: 400, retryable: false });
    }
    if (!bucket) return { cancelledCount: 0 };
    const record = bucket.get(input.id);
    if (!record) return { cancelledCount: 0 };
    try {
      clearTimeout(record.timer);
    } catch {
      /* Ignore timers that already fired. */
    }
    bucket.delete(input.id);
    if (bucket.size === 0) scheduledNotifications.delete(key);
    return { cancelledCount: 1 };
  }
  return { cancelledCount: 0 };
}

export const cancelAllNotifications = async (
  userId: string,
  appKey: string,
): Promise<{ cancelledCount: number }> => cancelNotification({ userId, appKey, all: true });

export async function listScheduledNotifications(
  userId: string,
  appKey: string,
): Promise<ScheduledNotificationItem[]> {
  const key = hostKey(userId, appKey);
  const bucket = scheduledNotifications.get(key);
  if (!bucket) return [];
  return Array.from(bucket.values())
    .slice()
    .sort((left, right) => (left.fireAt < right.fireAt ? -1 : left.fireAt > right.fireAt ? 1 : 0))
    .map((record) => ({
      id: record.id,
      title: record.title,
      body: record.body,
      fireAt: record.fireAt,
      tag: record.tag,
    }));
}

export function clearScheduledNotificationsForApp(userId: string, appKey: string): void {
  const key = hostKey(userId, appKey);
  const bucket = scheduledNotifications.get(key);
  if (bucket) clearScheduledBucket(bucket);
  scheduledNotifications.delete(key);
}

export function clearAllScheduledNotifications(): void {
  for (const bucket of scheduledNotifications.values()) clearScheduledBucket(bucket);
  scheduledNotifications.clear();
}

export function clearNotificationRateForApp(userId: string, appKey: string): void {
  notificationRateTimestamps.delete(hostKey(userId, appKey));
}

// ---------------------------------------------------------------------------
// Location
// ---------------------------------------------------------------------------

export interface LocationHostOptions {
  userId: string;
  appKey: string;
  manifestLevel: LocationPermissionLevel;
  grantedPrecision?: LocationPermissionLevel | null;
  desiredAccuracy?: LocationPermissionLevel;
  timeoutMs?: number;
  onAudit?: (entry: {
    permission: PermissionId;
    action: string;
    outcome: string;
    detail?: string | null;
  }) => void;
}

export interface HostLocationPosition {
  latitude: number;
  longitude: number;
  accuracyMeters: number;
  precision: LocationPermissionLevel;
  timestamp: number;
}

interface CoarseOffset {
  lat: number;
  lng: number;
}

interface GeolocationPositionLike {
  coords: {
    latitude: number;
    longitude: number;
    accuracy?: number;
  };
  timestamp?: number;
}

const coarseOffsets = new Map<string, CoarseOffset>();

export function minLocationPrecision(
  manifestLevel: LocationPermissionLevel,
  grantedPrecision: LocationPermissionLevel | null | undefined,
  desiredAccuracy: LocationPermissionLevel,
): LocationPermissionLevel {
  const granted = grantedPrecision ?? "coarse";
  return manifestLevel === "coarse" || granted === "coarse" || desiredAccuracy === "coarse"
    ? "coarse"
    : "precise";
}

export const minPrecision = minLocationPrecision;

export function clearLocationOffsets(): void {
  coarseOffsets.clear();
}

export function clearLocationSessionForApp(userId: string, appKey: string): void {
  const suffix = `\0${userId}\0${appKey}`;
  for (const key of Array.from(coarseOffsets.keys())) {
    if (key.endsWith(suffix)) coarseOffsets.delete(key);
  }
}

function coarseOffsetKey(userId: string, appKey: string): string {
  return `${hostInstanceId()}\0${currentSession()}\0${userId}\0${appKey}`;
}

function getCoarseOffset(userId: string, appKey: string): CoarseOffset {
  const key = coarseOffsetKey(userId, appKey);
  const existing = coarseOffsets.get(key);
  if (existing) return existing;
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  const view = new DataView(bytes.buffer);
  const latUnit = view.getUint32(0, false) / 4294967296;
  const lngUnit = view.getUint32(4, false) / 4294967296;
  const offset: CoarseOffset = {
    lat: latUnit * 2 * COARSE_OFFSET_FRACTION - COARSE_OFFSET_FRACTION,
    lng: lngUnit * 2 * COARSE_OFFSET_FRACTION - COARSE_OFFSET_FRACTION,
  };
  coarseOffsets.set(key, offset);
  return offset;
}

function normalizeLongitude(longitude: number): number {
  let value = ((((longitude + 180) % 360) + 360) % 360) - 180;
  if (value < -180) value = -180;
  if (value > 180) value = 180;
  return value;
}

export async function getCurrentPosition(
  options: LocationHostOptions,
): Promise<HostLocationPosition> {
  if (typeof document !== "undefined" && document.visibilityState === "hidden") {
    throw codedError("MEDIA_SUSPENDED_BACKGROUND", "后台不可获取定位", {
      status: 403,
      retryable: false,
    });
  }
  const geolocation = typeof navigator !== "undefined" ? navigator.geolocation : undefined;
  if (!geolocation || typeof geolocation.getCurrentPosition !== "function") {
    recordExtensionAudit(options, "location", "position", "unavailable");
    throw codedError("LOCATION_UNAVAILABLE", "当前环境不可获取定位", {
      status: 503,
      retryable: false,
    });
  }
  const effectivePrecision = minLocationPrecision(
    options.manifestLevel,
    options.grantedPrecision ?? "coarse",
    options.desiredAccuracy ?? "coarse",
  );
  const timeoutMs = Math.max(1000, Math.min(15000, Math.floor(options.timeoutMs ?? 10000)));
  let watchTimer: ReturnType<typeof setTimeout> | undefined;
  const position = await new Promise<GeolocationPositionLike>((resolve, reject) => {
    let settled = false;
    const finish = (handler: () => void) => {
      if (settled) return;
      settled = true;
      if (watchTimer !== undefined) clearTimeout(watchTimer);
      handler();
    };
    const unavailable = () =>
      codedError("LOCATION_UNAVAILABLE", "无法获取当前位置", {
        status: 503,
        retryable: false,
      });
    watchTimer = setTimeout(() => {
      finish(() => reject(unavailable()));
    }, timeoutMs + 500);
    const unrefable = watchTimer as unknown as { unref?: () => void };
    try {
      unrefable.unref?.();
    } catch {
      /* Browser timers have no unref. */
    }
    try {
      geolocation.getCurrentPosition(
        (result) => {
          finish(() => resolve(result as unknown as GeolocationPositionLike));
        },
        () => {
          finish(() => reject(unavailable()));
        },
        {
          enableHighAccuracy: effectivePrecision === "precise",
          timeout: timeoutMs,
          maximumAge: 0,
        },
      );
    } catch {
      finish(() => reject(unavailable()));
    }
  }).catch((cause: unknown) => {
    recordExtensionAudit(options, "location", "position", "unavailable");
    if (cause instanceof Error && (cause as CodedError).code) throw cause;
    throw codedError("LOCATION_UNAVAILABLE", "无法获取当前位置", {
      status: 503,
      retryable: false,
    });
  });
  const coords = position?.coords;
  const rawLatitude = coords?.latitude;
  const rawLongitude = coords?.longitude;
  if (
    typeof rawLatitude !== "number" ||
    !Number.isFinite(rawLatitude) ||
    typeof rawLongitude !== "number" ||
    !Number.isFinite(rawLongitude) ||
    rawLatitude < -90 ||
    rawLatitude > 90 ||
    rawLongitude < -180 ||
    rawLongitude > 180
  ) {
    recordExtensionAudit(options, "location", "position", "invalid");
    throw codedError("LOCATION_UNAVAILABLE", "定位结果无效", {
      status: 503,
      retryable: false,
    });
  }
  const timestamp =
    typeof position.timestamp === "number" &&
    Number.isFinite(position.timestamp) &&
    position.timestamp >= 0
      ? Math.floor(position.timestamp)
      : Math.floor(Date.now());
  if (effectivePrecision === "precise") {
    const accuracyMeters =
      typeof coords?.accuracy === "number" &&
      Number.isFinite(coords.accuracy) &&
      coords.accuracy >= 0
        ? coords.accuracy
        : 0;
    recordExtensionAudit(options, "location", "position", "ok", "precise");
    return {
      latitude: rawLatitude,
      longitude: rawLongitude,
      accuracyMeters,
      precision: "precise",
      timestamp,
    };
  }
  const stepLat = MAX_COARSE_LAT_STEP;
  const stepLon = MAX_COARSE_LAT_STEP / Math.max(0.2, Math.cos((rawLatitude * Math.PI) / 180));
  const centerLat = (Math.floor(rawLatitude / stepLat) + 0.5) * stepLat;
  const centerLon = (Math.floor(rawLongitude / stepLon) + 0.5) * stepLon;
  const offset = getCoarseOffset(options.userId, options.appKey);
  const quantizedLatitude = Math.max(-90, Math.min(90, centerLat + offset.lat * stepLat));
  const quantizedLongitude = normalizeLongitude(centerLon + offset.lng * stepLon);
  recordExtensionAudit(options, "location", "position", "ok", "coarse");
  return {
    latitude: quantizedLatitude,
    longitude: quantizedLongitude,
    accuracyMeters: COARSE_ACCURACY_METERS,
    precision: "coarse",
    timestamp,
  };
}

// ---------------------------------------------------------------------------
// Wake lock
// ---------------------------------------------------------------------------

interface WakeLockSentinelLike {
  released?: boolean;
  release?: () => Promise<void> | void;
  addEventListener?: (type: string, listener: () => void) => void;
}

interface WakeLockEntry {
  userId: string;
  appKey: string;
  sentinel: WakeLockSentinelLike;
}

interface WakeLockNavigator {
  wakeLock?: {
    request?: (type: "screen") => Promise<WakeLockSentinelLike>;
  };
}

export interface WakeLockOptions {
  userId: string;
  appKey: string;
  onAudit?: (entry: {
    permission: PermissionId;
    action: string;
    outcome: string;
    detail?: string | null;
  }) => void;
}

const activeWakeLocks = new Map<string, WakeLockEntry>();

export function getWakeLockActive(userId: string, appKey: string): boolean {
  const entry = activeWakeLocks.get(hostKey(userId, appKey));
  if (!entry) return false;
  if (entry.sentinel.released === true) {
    activeWakeLocks.delete(hostKey(userId, appKey));
    return false;
  }
  return true;
}

export async function requestWakeLock(options: WakeLockOptions): Promise<{ active: boolean }> {
  if (typeof document !== "undefined" && document.visibilityState === "hidden") {
    throw codedError("MEDIA_SUSPENDED_BACKGROUND", "后台不可请求屏幕常亮", {
      status: 403,
      retryable: false,
    });
  }
  if (getWakeLockActive(options.userId, options.appKey)) {
    return { active: true };
  }
  const wakeLock =
    typeof navigator !== "undefined"
      ? (navigator as unknown as WakeLockNavigator).wakeLock
      : undefined;
  if (!wakeLock || typeof wakeLock.request !== "function") {
    return { active: false };
  }
  try {
    const sentinel = await wakeLock.request("screen");
    if (!sentinel || typeof sentinel !== "object") return { active: false };
    const key = hostKey(options.userId, options.appKey);
    activeWakeLocks.set(key, {
      userId: options.userId,
      appKey: options.appKey,
      sentinel,
    });
    try {
      sentinel.addEventListener?.("release", () => {
        const current = activeWakeLocks.get(key);
        if (current?.sentinel === sentinel) activeWakeLocks.delete(key);
      });
    } catch {
      /* Listener support is optional. */
    }
    recordExtensionAudit(options, "display.wakeLock", "request", "active");
    return { active: true };
  } catch {
    return { active: false };
  }
}

export async function releaseWakeLock(userId: string, appKey: string): Promise<{ active: false }> {
  const key = hostKey(userId, appKey);
  const entry = activeWakeLocks.get(key);
  if (!entry) return { active: false };
  activeWakeLocks.delete(key);
  try {
    await entry.sentinel.release?.();
  } catch {
    /* The sentinel may already be released. */
  }
  return { active: false };
}

export function releaseAllWakeLocks(): void {
  const entries = Array.from(activeWakeLocks.values());
  activeWakeLocks.clear();
  for (const entry of entries) {
    try {
      void Promise.resolve(entry.sentinel.release?.()).catch(() => {});
    } catch {
      /* Ignore release failures during teardown. */
    }
  }
}

// ---------------------------------------------------------------------------
// Haptics
// ---------------------------------------------------------------------------

const hapticTimestamps = new Map<string, number[]>();

export const HAPTIC_PATTERNS: Readonly<Record<HapticKind, number | readonly number[]>> = {
  light: 10,
  medium: 20,
  heavy: 35,
  success: [12, 30, 12],
  warning: [20, 40, 20],
  error: [30, 50, 30],
};

export async function triggerHaptic(options: {
  userId: string;
  appKey: string;
  kind: HapticKind;
  onAudit?: (entry: {
    permission: PermissionId;
    action: string;
    outcome: string;
    detail?: string | null;
  }) => void;
}): Promise<true> {
  if (!HAPTIC_KINDS.includes(options.kind)) {
    throw codedError("VALIDATION_FAILED", "触觉反馈类型无效", {
      status: 400,
      retryable: false,
    });
  }
  const key = hostKey(options.userId, options.appKey);
  const now = Date.now();
  const stamps = (hapticTimestamps.get(key) ?? []).filter(
    (timestamp) => now - timestamp < HAPTIC_RATE_WINDOW_MS,
  );
  if (stamps.length >= HAPTIC_RATE_LIMIT) {
    const oldest = stamps[0] ?? now;
    const retryAfterMs = Math.max(1, oldest + HAPTIC_RATE_WINDOW_MS - now);
    hapticTimestamps.set(key, stamps);
    throw codedError("RATE_LIMITED", "触觉反馈频率超出上限", {
      status: 429,
      retryable: true,
      retryAfterSeconds: Math.max(1, Math.ceil(retryAfterMs / 1000)),
      retryAfterMs,
    });
  }
  stamps.push(now);
  hapticTimestamps.set(key, stamps);
  const pattern = HAPTIC_PATTERNS[options.kind];
  try {
    if (typeof navigator !== "undefined" && typeof navigator.vibrate === "function") {
      const vibratePattern = Array.isArray(pattern) ? [...pattern] : pattern;
      navigator.vibrate(vibratePattern as number | number[]);
    }
  } catch {
    /* Unsupported vibration devices fail silently. */
  }
  recordExtensionAudit(options, "device.haptics", "trigger", "ok", options.kind);
  return true;
}

export const triggerHaptics = triggerHaptic;

// ---------------------------------------------------------------------------
// Global teardown and unified sandbox wipe re-export
// ---------------------------------------------------------------------------

subscribePermissionChanges((event) => {
  if (event.kind === "updated") {
    if (event.permission === "notifications" && event.status && !event.status.granted) {
      clearScheduledNotificationsForApp(event.userId, event.appKey);
    }
    if (event.permission === "display.wakeLock" && event.status && !event.status.granted) {
      void releaseWakeLock(event.userId, event.appKey).catch(() => {});
    }
    if (event.permission === "location" && event.status && !event.status.granted) {
      clearLocationSessionForApp(event.userId, event.appKey);
    }
    return;
  }
  if (event.kind === "reset" || event.kind === "sandbox_wiped") {
    clearScheduledNotificationsForApp(event.userId, event.appKey);
    clearLocationSessionForApp(event.userId, event.appKey);
    void releaseWakeLock(event.userId, event.appKey).catch(() => {});
  }
});

if (typeof document !== "undefined") {
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") releaseAllWakeLocks();
  });
}

onSessionReset(() => {
  clearAllScheduledNotifications();
  notificationRateTimestamps.clear();
  clearLocationOffsets();
  releaseAllWakeLocks();
  hapticTimestamps.clear();
});

export { wipeSandboxAppState } from "./PermissionLedger.js";
