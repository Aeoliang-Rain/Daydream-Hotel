import type { Invocation } from "./program.js";

export type CachedEntry<T = unknown> = {
  value: T | null;
  revision?: string;
  /** Unix seconds from the last successful hotel read, never extended offline. */
  cache: { source: "hotel" | "device"; updatedAt: number; validUntil: number };
};

function request(resource: string, operation: Record<string, string>): Invocation {
  return { name: "records.request", version: 1, input: { resource, operation } };
}

/** Native traveler only. Select ordinary, owner-only cloud keys explicitly.
 * cacheClear never modifies cloud records, local databases or drafts. */
export const recordCache = {
  get: (resource: string, key: string) => request(resource, { kind: "cacheGet", key }),
  clear: (resource: string) => request(resource, { kind: "cacheClear" }),
};
