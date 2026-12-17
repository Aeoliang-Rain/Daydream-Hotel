import { DaydreamError } from "./errors.js";
import { rpc } from "./runtime.js";

export interface NotificationSendInput {
  title: string;
  body: string;
  tag?: string;
}

export interface NotificationScheduleInput {
  title: string;
  body: string;
  delayMs: number;
  tag?: string;
}

export interface NotificationSendResult {
  id: string;
  deliveredVia: "system" | "in_app";
}

export interface NotificationScheduleResult {
  id: string;
  fireAt: string;
}

export interface ScheduledNotificationItem {
  id: string;
  title: string;
  body: string;
  fireAt: string;
  tag: string | null;
}

export interface NotificationCancelResult {
  cancelledCount: number;
}

export interface NotificationsApi {
  send(input: NotificationSendInput): Promise<NotificationSendResult>;
  schedule(input: NotificationScheduleInput): Promise<NotificationScheduleResult>;
  cancel(id: string): Promise<NotificationCancelResult>;
  cancelAll(): Promise<NotificationCancelResult>;
  listScheduled(): Promise<ScheduledNotificationItem[]>;
}

const DISPLAY_EMOJI_PATTERN =
  /[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}]|\u20e3|\ufe0f/u;
const CONTROL_CHARACTER_PATTERN = /[\p{Cc}]/u;
const TAG_PATTERN = /^[A-Za-z0-9_-]{1,32}$/;
const UUID_PATTERN =
  /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const MIN_DELAY_MS = 1000;
const MAX_DELAY_MS = 86400000;

function validationError(message: string): DaydreamError {
  return new DaydreamError("VALIDATION_FAILED", message, { status: 400 });
}

function requireDisplayText(value: unknown, maxLength: number, label: string): string {
  if (typeof value !== "string") {
    throw validationError(`Invalid notification ${label}`);
  }
  if (CONTROL_CHARACTER_PATTERN.test(value)) {
    throw validationError(`Invalid notification ${label}`);
  }
  const trimmed = value.trim();
  if (trimmed.length < 1 || trimmed.length > maxLength) {
    throw validationError(`Invalid notification ${label}`);
  }
  if (DISPLAY_EMOJI_PATTERN.test(trimmed)) {
    throw validationError(`Invalid notification ${label}`);
  }
  return trimmed;
}

function readTag(value: unknown): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "string" || !TAG_PATTERN.test(value)) {
    throw validationError("Invalid notification tag");
  }
  return value;
}

function requireInputRecord(input: unknown): Record<string, unknown> {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw validationError("Invalid notification input");
  }
  return input as Record<string, unknown>;
}

function normalizeSendResult(raw: unknown): NotificationSendResult {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw validationError("Invalid notification response");
  }
  const record = raw as Record<string, unknown>;
  const id = record.id;
  if (typeof id !== "string") {
    throw validationError("Invalid notification response");
  }
  return {
    id,
    deliveredVia: record.deliveredVia === "system" ? "system" : "in_app",
  };
}

function normalizeScheduledItem(raw: unknown): ScheduledNotificationItem {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw validationError("Invalid scheduled notification");
  }
  const record = raw as Record<string, unknown>;
  return {
    id: typeof record.id === "string" ? record.id : "",
    title: typeof record.title === "string" ? record.title : "",
    body: typeof record.body === "string" ? record.body : "",
    fireAt: typeof record.fireAt === "string" ? record.fireAt : "",
    tag: typeof record.tag === "string" ? record.tag : null,
  };
}

/** App notification delivery and scheduling helpers. */
export const notifications: NotificationsApi = {
  async send(input: NotificationSendInput): Promise<NotificationSendResult> {
    const record = requireInputRecord(input);
    const title = requireDisplayText(record.title, 80, "title");
    const body = requireDisplayText(record.body, 200, "body");
    const tag = readTag(record.tag);
    const args: Record<string, unknown> = { title, body };
    if (tag !== undefined) args.tag = tag;
    return normalizeSendResult(await rpc<unknown>("notifications.send", args));
  },

  async schedule(input: NotificationScheduleInput): Promise<NotificationScheduleResult> {
    const record = requireInputRecord(input);
    const title = requireDisplayText(record.title, 80, "title");
    const body = requireDisplayText(record.body, 200, "body");
    const delayMs = record.delayMs;
    if (
      typeof delayMs !== "number" ||
      !Number.isInteger(delayMs) ||
      delayMs < MIN_DELAY_MS ||
      delayMs > MAX_DELAY_MS
    ) {
      throw validationError("Invalid notification delay");
    }
    const tag = readTag(record.tag);
    const args: Record<string, unknown> = { title, body, delayMs };
    if (tag !== undefined) args.tag = tag;
    const response = await rpc<unknown>("notifications.schedule", args);
    if (!response || typeof response !== "object" || Array.isArray(response)) {
      throw validationError("Invalid notification schedule response");
    }
    const result = response as Record<string, unknown>;
    const id = result.id;
    const fireAt = result.fireAt;
    if (typeof id !== "string" || typeof fireAt !== "string") {
      throw validationError("Invalid notification schedule response");
    }
    return { id, fireAt };
  },

  async cancel(id: string): Promise<NotificationCancelResult> {
    if (typeof id !== "string" || !UUID_PATTERN.test(id)) {
      throw validationError("Invalid notification id");
    }
    const response = await rpc<unknown>("notifications.cancel", { id });
    if (!response || typeof response !== "object" || Array.isArray(response)) {
      throw validationError("Invalid notification cancel response");
    }
    const record = response as Record<string, unknown>;
    return {
      cancelledCount:
        typeof record.cancelledCount === "number" && Number.isFinite(record.cancelledCount)
          ? record.cancelledCount
          : 0,
    };
  },

  async cancelAll(): Promise<NotificationCancelResult> {
    const response = await rpc<unknown>("notifications.cancel", { all: true });
    if (!response || typeof response !== "object" || Array.isArray(response)) {
      throw validationError("Invalid notification cancel response");
    }
    const record = response as Record<string, unknown>;
    return {
      cancelledCount:
        typeof record.cancelledCount === "number" && Number.isFinite(record.cancelledCount)
          ? record.cancelledCount
          : 0,
    };
  },

  async listScheduled(): Promise<ScheduledNotificationItem[]> {
    const response = await rpc<unknown>("notifications.listScheduled", {});
    if (!Array.isArray(response)) {
      throw validationError("Invalid scheduled notification response");
    }
    return response.map(normalizeScheduledItem);
  },
};
