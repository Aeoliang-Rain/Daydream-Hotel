import type { Invocation } from "./program.js";

/** Requests for the dream's local business layer. The hotel local backend
 * checks the issuing ticket and keeps decryption keys out of both frontends. */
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
