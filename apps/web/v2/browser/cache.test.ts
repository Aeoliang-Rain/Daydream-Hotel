import { describe, expect, it } from "vitest";
import type { SyncPullResult } from "../../../../platform/sdk/src/privacy";
import { SyncCache } from "./cache";

const base = {
  dream: "dream",
  digest: "edition",
  epoch: 1,
  resource: "journal",
  localDigest: "bridge",
  issuingModule: "journal",
  run: "run",
  request: "request",
  operation: { kind: "authorizeCacheRead" },
};
const request = { ...base, cacheRequest: "request" };
const pull = { ...base, pullId: "new" };

function page(first: number, count: number, nextCursor?: string): SyncPullResult {
  return {
    dream: "dream",
    digest: "edition",
    epoch: 1,
    nextCursor,
    objects: [
      {
        resource: "journal",
        localDigests: ["bridge", "other"],
        objectId: "object",
        keyVersion: 2,
        kind: "database",
        items: Array.from({ length: count }, (_, i) => ({
          format: "daydream.autosync/1",
          nonceB64: "A".repeat(16),
          ciphertextB64: "A".repeat(24),
          scope: {
            instanceId: "hotel",
            userId: "user",
            dreamId: "dream",
            objectId: "object",
            keyVersion: 2,
            itemId: String(first + i),
            revision: 1,
          },
        })),
      },
    ],
  };
}

function approved(mode = "once") {
  return {
    state: "approved",
    value: { authorized: true },
    syncKey: {
      mode,
      version: 2,
      issuingModule: "journal",
      digest: "edition",
      epoch: 1,
      localDigest: "bridge",
      objectId: "object",
      expires: Math.floor(Date.now() / 1000) + 600,
      keyB64: btoa("k".repeat(32)),
    },
  };
}
function fixture() {
  const objects = new Map<string, unknown>();
  const vault = {
    async get<T>(key: string) {
      return objects.get(key) as T | undefined;
    },
    async put(key: string, value: unknown, check?: () => void) {
      check?.();
      objects.set(key, value);
    },
    async remove(key: string) {
      objects.delete(key);
    },
  };
  const cache = new SyncCache(
    vault,
    "hotel",
    "user",
    async () => (instance, user, key, packet, expected) => {
      expect(instance).toBe("hotel");
      expect(user).toBe("user");
      expect(key[0]).toBe(107);
      const scope = JSON.parse(expected);
      expect(JSON.parse(packet).scope).toEqual(scope);
      return new TextEncoder().encode(JSON.stringify({ text: `note${scope.itemId}` }));
    },
  );
  async function receive(
    cmd: string,
    data: Record<string, unknown>,
    result: Record<string, unknown>,
  ) {
    await cache.before(cmd, data);
    await cache.after(cmd, data, result);
  }
  return { objects, cache, receive };
}

describe("browser-local ciphertext cache", () => {
  it("commits a full 129-item object and consumes one authorization even with concurrent reads", async () => {
    const { objects, cache, receive } = fixture();
    await receive("syncPull", pull, page(0, 128, "next"));
    expect(objects.size).toBe(0);
    await expect(cache.before("syncCachedRead", request)).rejects.toThrow("SYNC_CACHE_EMPTY");
    await receive("syncPull", { ...pull, cursor: "next" }, page(128, 1));
    await expect(cache.before("syncCachedRead", request)).rejects.toThrow("SYNC_KEY_REQUIRED");
    const answer = approved();
    await receive("privacyRead", base, answer);
    expect(answer).not.toHaveProperty("syncKey");
    await expect(
      cache.before("syncCachedRead", { ...request, cacheRequest: "other" }),
    ).rejects.toThrow("SYNC_KEY_REQUIRED");
    for (const wrong of [{ issuingModule: "other" }, { localDigest: "other" }])
      await expect(cache.before("syncCachedRead", { ...request, ...wrong })).rejects.toThrow(
        "SYNC_KEY_REQUIRED",
      );
    const reads = await Promise.allSettled([
      cache.before("syncCachedRead", request),
      cache.before("syncCachedRead", request),
    ]);
    expect(reads.filter((r) => r.status === "rejected")).toHaveLength(1);
    const result = reads.find((r) => r.status === "fulfilled")?.value as {
      items: { value: { text: string } }[];
    };
    expect(result.items).toHaveLength(129);
    expect(result.items.at(-1)?.value.text).toBe("note128");
    expect(JSON.stringify([...objects])).not.toContain("note128");
    expect(JSON.stringify([...objects])).not.toContain("keyB64");
    await expect(cache.before("syncCachedRead", request)).rejects.toThrow("SYNC_KEY_REQUIRED");
  });

  it("retires old keys and unfinished pages on a policy denial, including a late approval", async () => {
    const { cache, receive } = fixture();
    await receive("syncPull", pull, page(0, 1));
    for (const mode of ["once", "running", "remember"]) {
      await receive("privacyRead", base, approved(mode));
      await receive("syncPull", pull, page(1, 1, "next"));
      const pending = { ...base, request: "pending" };
      await cache.before("privacyRead", pending);
      cache.rejected(base, "TABLE_MODE_DISABLED");
      await expect(cache.before("syncCachedRead", request)).rejects.toThrow("SYNC_KEY_REQUIRED");
      await expect(cache.after("privacyRead", pending, approved(mode))).rejects.toThrow(
        "PRIVACY_CONTEXT_CHANGED",
      );
      await expect(receive("syncPull", { ...pull, cursor: "next" }, page(2, 1))).rejects.toThrow(
        "PRIVACY_CONTEXT_CHANGED",
      );
    }
    await receive("privacyRead", base, approved("remember"));
    cache.rejected(base, "OFFLINE");
    expect(await cache.before("syncCachedRead", request)).toMatchObject({
      items: [{ itemId: "0" }],
    });
    cache.rejected(base, "RECORD_SCHEMA_CHANGED");
    cache.rejected(base, "OFFLINE");
    await expect(cache.before("syncCachedRead", request)).rejects.toThrow("SYNC_KEY_REQUIRED");
  });

  it("pauses only the affected object even before a full pull completes", async () => {
    const { cache, receive } = fixture();
    await receive("syncPull", pull, page(0, 1));
    await receive("privacyRead", base, approved("running"));
    const other = { ...request, resource: "other" };
    const healthy = page(1, 1);
    const object = healthy.objects[0]!;
    object.resource = "other";
    object.objectId = "healthy";
    object.items[0]!.scope.objectId = "healthy";
    await receive("syncPull", { ...other, pullId: "other" }, healthy);
    const approval = approved("remember");
    approval.syncKey.objectId = "healthy";
    await receive("privacyRead", other, approval);
    const all = { dream: "dream", digest: "edition", epoch: 1, pullId: "all" };
    await receive("syncPull", all, {
      ...healthy,
      nextCursor: "later",
      paused: [{ resource: "journal", objectId: "object", error: "TABLE_MODE_DISABLED" }],
    });
    await expect(cache.before("syncCachedRead", request)).rejects.toThrow("SYNC_KEY_REQUIRED");
    expect(await cache.before("syncCachedRead", other)).toMatchObject({ items: [{ itemId: "1" }] });
    await receive("privacyRead", base, approved("remember"));
    await receive(
      "privacyRead",
      { ...base, operation: { kind: "kvGet", key: "title" } },
      {
        state: "approved",
        value: { value: "a permitted field" },
        objectId: "object",
        discardSyncKey: true,
        syncPaused: "TABLE_MODE_DISABLED",
      },
    );
    await expect(cache.before("syncCachedRead", request)).rejects.toThrow("SYNC_KEY_REQUIRED");
    expect(await cache.before("syncCachedRead", other)).toMatchObject({ items: [{ itemId: "1" }] });
  });

  it("keeps the last complete copy on interruption, stops at logout or a changed edition", async () => {
    const { cache, receive } = fixture();
    await receive("syncPull", pull, page(0, 1));
    await receive("privacyRead", base, approved("running"));
    await receive("syncPull", pull, page(1, 1, "next"));
    await expect(receive("syncPull", { ...pull, cursor: "next" }, page(1, 1))).rejects.toThrow(
      "SYNC_PULL_INCOMPLETE",
    );
    expect(await cache.before("syncCachedRead", request)).toMatchObject({
      items: [{ itemId: "0" }],
    });
    await cache.before("endPrivacyRun", { run: "run" });
    await expect(cache.before("syncCachedRead", request)).rejects.toThrow("SYNC_KEY_REQUIRED");
    await receive("privacyRead", base, approved("remember"));
    await cache.after("open", { dream: "dream", digest: "new" }, { epoch: 1 });
    await expect(cache.before("syncCachedRead", request)).rejects.toThrow("SYNC_KEY_REQUIRED");
    await expect(cache.before("syncCachedRead", { ...request, epoch: 2 })).rejects.toThrow(
      "SYNC_CACHE_EMPTY",
    );
    const answer = approved();
    await cache.before("privacyRead", base);
    cache.clear();
    await expect(cache.after("privacyRead", base, answer)).rejects.toThrow(
      "PRIVACY_CONTEXT_CHANGED",
    );
    expect(answer).not.toHaveProperty("syncKey");
    await expect(cache.before("syncCachedRead", request)).rejects.toThrow("SYNC_KEY_REQUIRED");
  });
});
