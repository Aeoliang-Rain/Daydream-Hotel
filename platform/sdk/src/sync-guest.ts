import type { Invocation } from "./program.js";

/** Portable guest request constructors for host-managed encrypted cloud sync cache.
 * Sync keys stay inside the trusted host cache and are never exposed to guest code. */
export const sync = {
  pull: (resource: string): Invocation => ({
    name: "records.request",
    version: 1,
    input: { resource, operation: { kind: "syncPull" } },
  }),
  readCached: (resource: string, authorize = true): Invocation => ({
    name: "records.request",
    version: 1,
    input: { resource, operation: { kind: "syncCachedRead", authorize } },
  }),
};
