// @vitest-environment node
import type { ChatWsDownlinkFrame, ChatWireMessageRecord as Message } from "@daydream/contracts";
import { afterEach, expect, it, vi } from "vitest";
import { archive, reconcileArchive, restore } from "./backup";
import { ChatClient } from "./client";
import {
  type Anchor,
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

const mocks = vi.hoisted(() => ({
  resetHistory: vi.fn(async () => {}),
  apiFetch: vi.fn(),
  currentSession: vi.fn(() => 1),
  nativeHost: vi.fn(() => undefined),
  onSessionReset: vi.fn(),
  resolveApiUrl: vi.fn(),
}));
vi.mock("./history", () => ({
  History: class {},
  resetHistory: mocks.resetHistory,
}));
vi.mock("@daydream/sdk/host", () => ({
  DaydreamApiError: class extends Error {},
  apiFetch: mocks.apiFetch,
  currentSession: mocks.currentSession,
  nativeHost: mocks.nativeHost,
  onSessionReset: mocks.onSessionReset,
  resolveApiUrl: mocks.resolveApiUrl,
}));
afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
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

const snapshot = {
  instanceId: owner.instanceId,
  snapshotEventSeq: "20",
  activeChannelEpochId: "1",
  activeRosterVersion: "1",
  latestKtSeq: "0",
  latestKtEntrySha256: "0".repeat(64),
  messages: [],
};
const mailbox = {
  epoch: "1",
  roster: "1",
  incoming: [],
  remaining: 128,
  sent: [],
  closing: [],
};

function runtime() {
  let tail = Promise.resolve();
  const timers: Array<() => void> = [];
  vi.stubGlobal("navigator", {
    locks: {
      request: (_key: string, _opts: unknown, task: () => Promise<unknown>) => {
        const run = tail.then(() => task());
        tail = run.then(
          () => undefined,
          () => undefined,
        );
        return run;
      },
    },
  });
  vi.stubGlobal("window", {
    setTimeout: (handler: () => void) => {
      timers.push(handler);
      return timers.length;
    },
    clearTimeout: (id?: number) => {
      if (id) timers[id - 1] = () => {};
    },
  });
  return timers;
}

function chatClient() {
  const device = identity(owner.instanceId, owner.userId).device;
  const state = {
    identity: { device },
    epoch: "1",
    chains: {},
    cursor: "10",
    maxId: 0,
  };
  const anchor: Anchor = {
    seq: "0",
    digest: "0".repeat(64),
    roster: "1",
    devices: [device],
    membership: { [device.deviceId]: { joined: "1" } },
  };
  const history = {
    state,
    anchor,
    load: vi.fn(async () => state),
    save: vi.fn(async () => {}),
    saveAnchor: vi.fn(async () => {}),
    recalibrate: vi.fn(async () => {}),
    switchEpoch: vi.fn(async () => {}),
    dispose: vi.fn(),
  };
  const errors: string[] = [];
  const client = new ChatClient(vi.fn(), (message) => errors.push(message));
  const session = { ...owner, csrf: null, admin: false };
  Object.assign(client, { session, history });
  return { client, history, device, errors, session };
}

type ClientInternals = {
  terminal: boolean;
  deviceRevoked: boolean;
  retry?: number;
  handleFrame(frame: ChatWsDownlinkFrame): void;
  handleSocketClosed(code: number, reason: string): void;
};

async function flushUntil(condition: () => boolean) {
  for (let i = 0; i < 100 && !condition(); i++) await Promise.resolve();
}

it("recalibrates on cursor expiry without wiping local keys or turning terminal", async () => {
  const timers = runtime();
  const { client, history, device, errors } = chatClient();
  const request = vi.fn(async (route: string) => {
    if (route === "recalibrate") return snapshot;
    if (route === `devices/${device.deviceId}/mailbox`) return mailbox;
    throw new Error(`unexpected request ${route}`);
  });
  let subscribedCursor: string | undefined;
  const subscribe = vi.fn(async () => {
    subscribedCursor = history.state.cursor;
  });
  Object.assign(client, { request, subscribe });
  const internals = client as unknown as ClientInternals;
  internals.handleFrame({
    type: "control_error",
    code: "CURSOR_EXPIRED_RECALIBRATE",
    message: "CURSOR_EXPIRED_RECALIBRATE",
  });
  internals.handleSocketClosed(1008, "CLOSED");
  expect(timers).toHaveLength(1);
  timers[0]!();
  await flushUntil(() => subscribe.mock.calls.length > 0);
  expect(mocks.resetHistory).not.toHaveBeenCalled();
  expect(request).toHaveBeenCalledWith("recalibrate");
  expect(history.recalibrate).toHaveBeenCalledTimes(1);
  expect(history.state.cursor).toBe(snapshot.snapshotEventSeq);
  expect(history.dispose).not.toHaveBeenCalled();
  expect(client.device).toEqual(device);
  expect(client.status).not.toBe("error");
  expect(internals.terminal).toBe(false);
  expect(internals.deviceRevoked).toBe(false);
  expect(errors).toEqual([]);
  expect(subscribe).toHaveBeenCalledTimes(1);
  expect(subscribedCursor).toBe(snapshot.snapshotEventSeq);
});

it("wipes local history on device revocation without platform logout", async () => {
  const timers = runtime();
  const { client, history, errors, session } = chatClient();
  const request = vi.fn(async () => {
    throw new Error("unexpected request");
  });
  const subscribe = vi.fn(async () => {});
  Object.assign(client, { request, subscribe });
  const internals = client as unknown as ClientInternals;
  internals.handleFrame({
    type: "control_error",
    code: "UNAUTHORIZED",
    message: "DEVICE_REVOKED",
  });
  internals.handleSocketClosed(1008, "CLOSED");
  expect(internals.deviceRevoked).toBe(true);
  expect(internals.terminal).toBe(true);
  expect(client.status).toBe("error");
  expect(client.statusError).toBe("本设备已被吊销");
  expect(errors).toEqual(["本设备已被吊销"]);
  expect(mocks.resetHistory).toHaveBeenCalledTimes(1);
  expect(history.dispose).toHaveBeenCalledTimes(1);
  expect(timers).toHaveLength(0);
  expect(internals.retry).toBeUndefined();
  expect(subscribe).not.toHaveBeenCalled();
  expect(request).not.toHaveBeenCalled();
  expect(mocks.apiFetch).not.toHaveBeenCalled();
  expect(mocks.currentSession()).toBe(1);
  expect(client.session).toEqual(session);
});
