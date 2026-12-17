// Only the trusted host owns this dedicated worker. Never pass its port to a guest.
import init, { DeviceVault } from "./device.js";

const ready = init();
const failures = new Set([
  "INVALID_RECORD",
  "RANDOM_UNAVAILABLE",
  "UNTRUSTED_DEVICE",
  "PREKEY_EXPIRED",
  "MISSING_KEY",
  "RATCHET_GAP_EXCEEDED",
  "REPLAY",
  "INTEGRITY",
  "DEVICE_CHANGED",
  "NO_DEVICE",
  "UNKNOWN_OPERATION",
  "OUTBOX_FULL",
  "REQUEST_CONFLICT",
]);
const store = "identities";
function open() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open("daydream-device-v1", 1);
    request.onupgradeneeded = () => request.result.createObjectStore(store);
    request.onsuccess = () => resolve(request.result);
    request.onblocked = request.onerror = () => reject(Error("STORAGE"));
  });
}

function load(db, scope) {
  return new Promise((resolve, reject) => {
    const read = db.transaction(store).objectStore(store).get(scope);
    read.onsuccess = () => resolve(read.result);
    read.onerror = () => reject(Error("STORAGE"));
  });
}

// The vault, pending outputs and replay protection move together. Check both
// the random generation and the revision so another tab cannot revive an old device.
function commit(db, scope, prior, value) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, "readwrite", { durability: "strict" });
    const records = tx.objectStore(store);
    const read = records.get(scope);
    read.onsuccess = () => {
      if (
        read.result?.generation !== prior?.generation ||
        read.result?.revision !== prior?.revision
      ) {
        reject("DEVICE_CHANGED");
        tx.abort();
        return;
      }
      if (value) records.put({ ...value, revision: (prior?.revision ?? 0) + 1 }, scope);
      else records.delete(scope);
    };
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(Error("STORAGE"));
  });
}

async function create(instance, user, scope) {
  const device = new DeviceVault(instance, user, crypto.randomUUID());
  const key = crypto.getRandomValues(new Uint8Array(32));
  try {
    const root = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
      "encrypt",
      "decrypt",
    ]);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const sealed = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: new TextEncoder().encode(scope) },
      root,
      key,
    );
    return {
      root,
      iv,
      sealed,
      generation: crypto.randomUUID(),
      pending: [],
      identity: device.publicIdentity(),
      protectedState: device.protect(key),
    };
  } finally {
    key.fill(0);
    device.free();
  }
}

function perform(device, op, args) {
  const now = BigInt(Math.floor(Date.now() / 1000));
  const ctx = JSON.stringify(args.context);
  const sender = JSON.stringify(args.sender);
  switch (op) {
    case "storageSeal":
      return JSON.parse(device.storageSeal(ctx, JSON.stringify(args.targets), args.text));
    case "storageOpen":
      return device.storageOpen(ctx, JSON.stringify(args.delivery));
    case "storageShare":
      return JSON.parse(
        device.storageShare(ctx, JSON.stringify(args.delivery), JSON.stringify(args.targets)),
      );
    case "permit":
      return device.permit(JSON.stringify(args.challenge), JSON.stringify(args.approved), now);
    case "prepare":
      return JSON.parse(
        device.prepare(
          ctx,
          JSON.stringify(args.recipients),
          args.messageId,
          args.text,
          now,
          args.file,
        ),
      );
    case "delivery":
      return JSON.parse(device.delivery(ctx, args.messageId, false));
    case "settle":
      return device.delivery(ctx, args.messageId, true);
    case "reopen":
      return device.reopen(
        ctx,
        sender,
        JSON.stringify(args.envelope ?? null),
        JSON.stringify(args.message),
      );
    case "attest":
      return device.attest(
        JSON.stringify(args.challenge),
        args.action,
        JSON.stringify(args.target),
        now,
      );
    case "issue":
      return JSON.parse(device.issue(now));
    case "grant":
      return JSON.parse(
        device.grant(ctx, JSON.stringify(args.recipient), JSON.stringify(args.prekey), now),
      );
    case "accept":
      return device.accept(ctx, sender, JSON.stringify(args.envelope));
    case "send":
      return JSON.parse(device.send(ctx, args.messageId, args.text));
    case "receive":
      return device.receive(ctx, sender, JSON.stringify(args.message));
    case "retire":
      return device.retire(ctx, sender);
    default:
      throw "UNKNOWN_OPERATION";
  }
}

async function execute(db, { instance, user, generation, op, args = {} }) {
  if (![instance, user].every((v) => typeof v === "string" && v.length && v.length <= 256))
    throw "INVALID_RECORD";
  const scope = JSON.stringify([instance, user]);
  const prior = await load(db, scope);
  if (op === "status" || op === "create") {
    if (!prior && op === "status") return null;
    const entry = prior ?? (await create(instance, user, scope));
    if (!prior) await commit(db, scope, undefined, entry);
    return { generation: entry.generation, device: JSON.parse(entry.identity) };
  }
  if (!prior) throw "NO_DEVICE";
  if (prior.generation !== generation) throw "DEVICE_CHANGED";
  if (op === "clear") {
    await commit(db, scope, prior, null);
    return;
  }
  const key = new Uint8Array(
    await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: prior.iv,
        additionalData: new TextEncoder().encode(scope),
      },
      prior.root,
      prior.sealed,
    ),
  );
  let vault;
  try {
    vault = DeviceVault.resume(prior.identity, key, prior.protectedState);
    const owner = JSON.parse(vault.publicIdentity());
    if (owner.instanceId !== instance || owner.userId !== user) throw "DEVICE_CHANGED";
    // Immutable object operations never advance the messaging ratchet.
    if (["storageSeal", "storageOpen", "storageShare"].includes(op))
      return perform(vault, op, args);
    const { request, context } = args;
    const pending = prior.pending;
    const slot = pending.findIndex((v) => v.request === request);
    const tracked = ["send", "grant", "issue"].includes(op);
    if (tracked || op === "ack" || op === "retry") {
      if (typeof request !== "string" || !/^[a-f0-9-]{36}$/.test(request)) throw "INVALID_RECORD";
      if (tracked && slot >= 0) throw "REQUEST_CONFLICT";
      if (tracked && pending.length >= 64) throw "OUTBOX_FULL";
      if (!tracked && slot < 0) throw "MISSING_KEY";
    }
    let result;
    if (op === "ack" || op === "retry") {
      const existing = pending[slot];
      if (JSON.stringify(existing.context) !== JSON.stringify(context) || existing.op !== args.kind)
        throw "REQUEST_CONFLICT";
      if (op === "retry") result = existing.value;
      else pending.splice(slot, 1);
    } else {
      result = perform(vault, op, args);
      if (tracked) pending.push({ request, context, op, value: result });
      if (op === "retire") {
        prior.pending = pending.filter(
          (entry) =>
            entry.context?.app !== context.app || entry.context?.session !== context.session,
        );
      }
    }
    await commit(db, scope, prior, { ...prior, protectedState: vault.protect(key) });
    return result;
  } finally {
    key.fill(0);
    vault?.free();
  }
}

let serial = Promise.resolve();
self.onmessage = ({ data }) => {
  serial = serial.then(async () => {
    const id = data?.id;
    if (!Number.isSafeInteger(id)) return;
    let db;
    try {
      await ready;
      db = await open();
      const value = await execute(db, data);
      self.postMessage({ id, ok: true, value });
    } catch (error) {
      self.postMessage({ id, ok: false, code: failures.has(error) ? error : "DEVICE_UNAVAILABLE" });
    } finally {
      db?.close();
    }
  });
};
