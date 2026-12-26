import type { CollectionAccessPolicy, CollectionEvent } from "@daydream/contracts";
import { AppException } from "../../lib/http.js";

const MAX_SUBSCRIBERS_PER_USER = 8;
const MAX_SUBSCRIBERS_TOTAL = 1024;

export interface CollectionEventPayload {
  type: "created" | "updated" | "deleted";
  recordId: string;
  version: number;
  updatedAt: string | Date;
  access: CollectionAccessPolicy;
  createdById: string;
}

export interface CollectionEventSubscriptionOptions {
  appSlug: string;
  collection: string;
  userId: string;
  role: "admin" | "member";
  sessionId?: string | null;
  expiresAt?: number;
  onEvent: (event: CollectionEvent) => void;
  onClose: () => void;
}

export interface CollectionEventSubscription {
  close: () => void;
}

interface SubscriberEntry {
  appSlug: string;
  collection: string;
  partitionKey: string;
  userId: string;
  role: "admin" | "member";
  sessionId: string | null;
  expiresAt: number;
  deliver: (event: CollectionEvent) => void;
  terminate: () => void;
}

const subscribers = new Set<SubscriberEntry>();
const userConnectionCounts = new Map<string, number>();

export function subscribeCollectionEvents(
  options: CollectionEventSubscriptionOptions,
): CollectionEventSubscription {
  closeExpiredStreams();
  const currentUserCount = userConnectionCounts.get(options.userId) ?? 0;
  if (currentUserCount >= MAX_SUBSCRIBERS_PER_USER) {
    throw new AppException("RATE_LIMITED", "实时订阅连接数已达上限，请关闭部分连接后重试", {
      retryAfterSeconds: 5,
    });
  }
  if (subscribers.size >= MAX_SUBSCRIBERS_TOTAL) {
    throw new AppException("RATE_LIMITED", "实时订阅服务繁忙，请稍后重试", {
      retryAfterSeconds: 5,
    });
  }

  let closed = false;

  const entry: SubscriberEntry = {
    appSlug: options.appSlug,
    collection: options.collection,
    partitionKey: options.appSlug,
    userId: options.userId,
    role: options.role,
    sessionId: options.sessionId ?? null,
    expiresAt: options.expiresAt ?? Number.POSITIVE_INFINITY,
    deliver: options.onEvent,
    terminate: () => {
      if (closed) return;
      removeEntry();
      try {
        options.onClose();
      } catch {
        return;
      }
    },
  };

  function removeEntry() {
    if (closed) return;
    closed = true;
    subscribers.delete(entry);
    const count = userConnectionCounts.get(options.userId) ?? 0;
    if (count <= 1) userConnectionCounts.delete(options.userId);
    else userConnectionCounts.set(options.userId, count - 1);
  }

  subscribers.add(entry);
  userConnectionCounts.set(options.userId, currentUserCount + 1);

  return {
    close: () => {
      removeEntry();
    },
  };
}

export function publishCollectionEvent(
  appSlug: string,
  collection: string,
  event: CollectionEventPayload,
): void {
  const now = Date.now();
  const updatedAt =
    typeof event.updatedAt === "string" ? event.updatedAt : event.updatedAt.toISOString();
  const payload: CollectionEvent = {
    type: event.type,
    recordId: event.recordId,
    version: event.version,
    updatedAt,
  };
  for (const entry of Array.from(subscribers)) {
    if (entry.expiresAt <= now) {
      entry.terminate();
      continue;
    }
    if (entry.appSlug !== appSlug || entry.collection !== collection) continue;
    if (
      event.access === "private" &&
      entry.userId !== event.createdById &&
      entry.role !== "admin"
    ) {
      continue;
    }
    try {
      entry.deliver(payload);
    } catch {
      entry.terminate();
    }
  }
}

export function closePartitionStreams(partitionKey: string): void {
  for (const entry of Array.from(subscribers)) {
    if (entry.partitionKey === partitionKey) entry.terminate();
  }
}

export function closeUserStreams(userId: string): number {
  let closed = 0;
  for (const entry of Array.from(subscribers)) {
    if (entry.userId === userId) {
      entry.terminate();
      closed++;
    }
  }
  return closed;
}

export function closeSessionStreams(sessionId: string): number {
  let closed = 0;
  for (const entry of Array.from(subscribers)) {
    if (entry.sessionId === sessionId) {
      entry.terminate();
      closed++;
    }
  }
  return closed;
}

export function closeExpiredStreams(now = Date.now()): number {
  let closed = 0;
  for (const entry of Array.from(subscribers)) {
    if (entry.expiresAt <= now) {
      entry.terminate();
      closed++;
    }
  }
  return closed;
}

export function activeStreamCount(): number {
  return subscribers.size;
}
