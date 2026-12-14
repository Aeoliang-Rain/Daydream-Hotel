// @vitest-environment node
import type { ChatWireMessageRecord as Message } from "@daydream/contracts";
import { afterEach, expect, it, vi } from "vitest";
import { archive, reconcileArchive, restore } from "./backup";
import { ChatClient } from "./client";
import {
  type Device,
  b64,
  bytes,
  hash,
  identity,
  random,
  reconcileSafety,
  safetyBinding,
  safetyNumber,
} from "./crypto";

vi.mock("./history", () => ({}));
vi.mock("@daydream/sdk/host", () => ({ currentSession: () => 1 }));
afterEach(() => {
  vi.unstubAllGlobals();
});

const owner = { instanceId: crypto.randomUUID(), userId: crypto.randomUUID() };
const rows = Array.from(
  { length: 5 },
  (_, n) =>
    [crypto.randomUUID(), { kind: "text", markdown: String(n) }] as [
      string,
      { kind: "text"; markdown: string },
    ],
);
const pass = "test passphrase A";
it("opens only the selected generation and never combines passphrases", async () => {
  const first = await archive(owner, pass, rows.slice(0, 2));
  const second = await archive(owner, pass, rows);
  const other = await archive(owner, "test passphrase B", rows.slice(2));
  const versions = [other, second, first];
  const headers = versions.map((v) => v.header);
  const load = async (id: string) => versions.find((v) => v.header.archiveId === id)?.parts ?? [];
  await expect(restore(owner, pass, headers, load)).rejects.toThrow("口令");
  expect(await restore(owner, pass, [second.header], load)).toEqual(rows);
  expect(await restore(owner, pass, [first.header], load)).toEqual(rows.slice(0, 2));
  expect(await restore(owner, "test passphrase B", headers, load)).toEqual(rows.slice(2));
  await expect(restore(owner, "bad passphrase", [second.header], load)).rejects.toThrow("口令");
  await expect(
    restore({ ...owner, userId: crypto.randomUUID() }, pass, [second.header], load),
  ).rejects.toThrow("清单");
});
it("blocks a damaged newest manifest even when the old password still opens an earlier one", async () => {
  const old = await archive(owner, pass, rows.slice(0, 1));
  const latest = await archive(owner, pass, rows);
  const damaged = bytes(latest.header.ciphertext);
  damaged[damaged.length - 1] = (damaged.at(-1) ?? 0) ^ 1;
  const load = vi.fn(async () => old.parts);
  const bad = { ...latest.header, ciphertext: b64(damaged) };
  await expect(restore(owner, pass, [bad, old.header], load)).rejects.toThrow("清单损坏");
  await expect(restore(owner, pass, [bad], load)).rejects.toThrow("清单损坏");
  expect(load).not.toHaveBeenCalled();
  expect(await restore(owner, pass, [old.header], load)).toEqual(rows.slice(0, 1));
});

function record(messageId: string, n: number): Message {
  const body = random(272);
  return {
    messageId,
    instanceId: owner.instanceId,
    eventSeq: String(n + 1),
    channelEpochId: "1",
    senderUserId: owner.userId,
    senderDeviceId: crypto.randomUUID(),
    chainStep: n,
    clientMsgId: crypto.randomUUID(),
    envelopeKind: "text",
    cardLocalAppUuid: null,
    mediaItems: [],
    lifecycleState: "active",
    pinned: false,
    createdAt: new Date().toISOString(),
    ivBase64: b64(random(12)),
    paddedCiphertextBase64: b64(body),
    ciphertextSha256: hash(body),
    signatureBase64: b64(random(64)),
  };
}
it.each([101, 105])("stores all five and opens earlier history with %i messages", async (total) => {
  vi.stubGlobal("navigator", {
    locks: { request: (_key: string, _opts: unknown, task: () => unknown) => task() },
  });
  const { header, parts } = await archive(owner, pass, rows);
  const messages = Array.from({ length: total }, (_, n) =>
    record(rows[n]?.[0] ?? crypto.randomUUID(), n),
  );
  const saved = new Map();
  const deviceId = crypto.randomUUID();
  const client = new ChatClient(vi.fn(), vi.fn());
  Object.assign(client, {
    session: owner,
    views: messages.slice(-100).map((message) => ({ message })),
    history: {
      state: { identity: { device: { deviceId } } },
      load: vi.fn(),
      cacheArchive: (entries: typeof rows) => {
        for (const [id, value] of entries) saved.set(id, value);
      },
      read: (id: string) => saved.get(id),
    },
  });
  const request = vi
    .spyOn(client, "request")
    .mockResolvedValueOnce([header])
    .mockResolvedValueOnce(parts)
    .mockResolvedValueOnce(messages.slice(0, 5))
    .mockResolvedValueOnce(messages.slice(0, -100));
  expect(await client.unlock(pass, header.archiveId)).toMatchObject({ restored: 5, total: 5 });
  expect(request).toHaveBeenCalledWith("history", { deviceId, messageIds: rows.map(([id]) => id) });
  expect([...saved]).toEqual(rows);
  await client.loadEarlier();
  expect(request).toHaveBeenLastCalledWith("history", { deviceId, before: String(total - 99) });
  const views = [...(client.earlier?.views ?? []), ...client.views];
  expect(views.slice(0, 5).map((v) => [v.message.messageId, v.clear])).toEqual(rows);
});

it("requires a complete authoritative result and distinguishes each removal reason", () => {
  const records = rows.map(([id], n) => record(id, n));
  const reconcile = (list: Parameters<typeof reconcileArchive>[2]) =>
    reconcileArchive(owner.instanceId, rows, list);
  expect(() => reconcile(records.slice(1))).toThrow("核实");
  expect(() => reconcile([...records].reverse())).toThrow("核实");
  expect(() => reconcile(records.map((m) => ({ ...m, instanceId: "other" })))).toThrow("核实");
  expect(() => reconcile(records.map((m) => ({ ...m, paddedCiphertextBase64: null })))).toThrow(
    "核实",
  );
  const mixed = reconcile(
    records.map((m, n) => {
      if (n === 0) return { ...m, lifecycleState: "recalled" };
      if (n === 1) return { ...m, lifecycleState: "admin_deleted" };
      if (n === 2) return { ...m, lifecycleState: "not_retained" };
      return m;
    }),
  );
  expect(mixed.active).toEqual(rows.slice(3));
  expect(mixed.counts).toEqual({ recalled: 1, admin_deleted: 1, not_retained: 1 });
});
it("rejects absent, substituted, duplicate, truncated or corrupt parts and a false total", async () => {
  const { header, parts } = await archive(owner, pass, rows);
  const older = await archive(owner, pass, rows);
  const [a, b] = parts;
  if (!a || !b) throw new Error("expected two parts");
  const broken = {
    ...a,
    ciphertext: (a.ciphertext[0] === "A" ? "B" : "A") + a.ciphertext.slice(1),
  };
  for (const sample of [[], [a], [b], [b, a], [a, a], [a, b, b], [broken, b], older.parts]) {
    await expect(restore(owner, pass, [header, older.header], async () => sample)).rejects.toThrow(
      "分片",
    );
  }
  const duplicate = await archive(owner, pass, rows.concat(rows));
  await expect(
    restore(owner, pass, [duplicate.header], async () => duplicate.parts),
  ).rejects.toThrow("校验");
});
it("invalidates both displayed and verified numbers on either half changing, not on unrelated updates", () => {
  const { instanceId: i, userId: self } = owner;
  const peer = crypto.randomUUID();
  const make = (id: string) => identity(i, id).device;
  const left = make(self);
  const right = make(peer);
  const original = [left, right];
  const checks = {
    [peer]: { binding: safetyBinding(i, self, peer, original), verified: true, changed: false },
  };
  expect(reconcileSafety(i, self, [make(crypto.randomUUID()), right, left], checks)).toEqual(
    checks,
  );
  for (const d of original) {
    const extra = make(d.userId);
    const rotate = (key: keyof Device) =>
      original.map((v) => (v === d ? { ...d, [key]: extra[key] } : v));
    for (const changed of [
      [...original, extra],
      rotate("identitySignPubKeyBase64"),
      rotate("identityDhPubKeyBase64"),
    ]) {
      expect(safetyNumber(i, self, peer, changed)).not.toBe(safetyNumber(i, self, peer, original));
      const next = reconcileSafety(i, self, changed, checks);
      expect(next[peer]).toMatchObject({ verified: false, changed: true });
      expect(reconcileSafety(i, self, original, next)).toEqual(next);
    }
    const revoked = original.map((v) =>
      v === d ? { ...v, revokedAt: new Date().toISOString() } : v,
    );
    expect(reconcileSafety(i, self, revoked, checks)[peer]).toMatchObject({
      verified: false,
      changed: true,
    });
  }
});
