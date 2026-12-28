// Only the trusted host owns this dedicated worker. Never pass its port to a guest.
import init, { DeviceVault } from "./device.js";

const ready = init();
const failures = new Set([
  "INVALID_RECORD",
  "RECOVERY_RESOURCE_LIMIT",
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
  "PASSWORD_LOCKED",
]);
const store = "identities";
const MAX_GUARD_ENTRIES = 256;

const mlsOperations = new Set([
  "mlsGenerateKeyPackage",
  "mlsGenerateKeyPackages",
  "mlsCreateGroup",
  "mlsRecoverScope",
  "mlsPrepareAddMember",
  "mlsPrepareRemoveMember",
  "mlsPrepareSelfUpdate",
  "mlsConfirmPendingCommit",
  "mlsDiscardPendingCommit",
  "mlsJoinFromWelcome",
  "mlsProcessCommit",
  "mlsEncryptApplication",
  "mlsDecryptApplication",
  "mlsExportSecret",
  "mlsGroupSummary",
  "mlsLeaveLocal",
]);

const passwordOperations = new Set([
  "passwordWrapKey",
  "passwordUnwrapKey",
  "passwordSealPayload",
  "passwordOpenPayload",
]);
const passwordUnlockOperations = new Set(["passwordUnwrapKey", "passwordOpenPayload"]);
const syncOperations = new Set(["syncSealItem", "syncOpenItem"]);
const readOnlySecureOperations = new Set([
  "mlsGroupSummary",
  "mlsExportSecret",
  "passwordWrapKey",
  "passwordSealPayload",
  "syncSealItem",
  "syncOpenItem",
]);

function epoch(value) {
  if (!Number.isSafeInteger(value) || value < 0) throw "INVALID_RECORD";
  return BigInt(value);
}

function bytes(value, max, min = 0) {
  if (!(value instanceof Uint8Array) || value.byteLength < min || value.byteLength > max)
    throw "INVALID_RECORD";
  return value;
}

function stringArg(value, max) {
  if (typeof value !== "string" || !value.length || value.length > max) throw "INVALID_RECORD";
  return value;
}

function wipe(value) {
  if (value instanceof Uint8Array) value.fill(0);
}

function guardKeyForScope(owner, rawScope) {
  if (!rawScope || typeof rawScope !== "object" || Array.isArray(rawScope)) throw "INVALID_RECORD";
  const { instanceId, userId, dreamId, resourceId, keyVersion } = rawScope;
  const location = rawScope.location === undefined ? "cloud" : rawScope.location;
  if (
    typeof instanceId !== "string" ||
    typeof userId !== "string" ||
    typeof dreamId !== "string" ||
    !dreamId.length ||
    dreamId.length > 256 ||
    typeof resourceId !== "string" ||
    !resourceId.length ||
    resourceId.length > 256 ||
    (location !== "local" && location !== "cloud") ||
    !Number.isSafeInteger(keyVersion) ||
    keyVersion <= 0
  )
    throw "INVALID_RECORD";
  if (instanceId !== owner.instanceId || userId !== owner.userId) throw "UNTRUSTED_DEVICE";
  return JSON.stringify([instanceId, userId, dreamId, resourceId, location, keyVersion]);
}

function backoffDelaySecs(consecutiveFailures) {
  if (consecutiveFailures <= 2) return 0;
  if (consecutiveFailures === 3) return 5;
  if (consecutiveFailures === 4) return 15;
  if (consecutiveFailures === 5) return 60;
  if (consecutiveFailures <= 9) return 300;
  return 900;
}

async function loadGuards(prior, scope) {
  if (!prior.guardSealed) return {};
  try {
    const plain = new Uint8Array(
      await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: prior.guardIv,
          additionalData: new TextEncoder().encode(`guard:${scope}`),
        },
        prior.root,
        prior.guardSealed,
      ),
    );
    try {
      const parsed = JSON.parse(new TextDecoder().decode(plain));
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw Error();
      return parsed;
    } finally {
      plain.fill(0);
    }
  } catch {
    throw "INTEGRITY";
  }
}

async function sealGuards(root, scope, guards) {
  const guardIv = crypto.getRandomValues(new Uint8Array(12));
  const plain = new TextEncoder().encode(JSON.stringify(guards));
  try {
    const guardSealed = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: guardIv,
        additionalData: new TextEncoder().encode(`guard:${scope}`),
      },
      root,
      plain,
    );
    return { guardIv, guardSealed };
  } finally {
    plain.fill(0);
  }
}

function performSecureDeviceOperation(device, op, a) {
  const gid = () => {
    const value = stringArg(a.groupIdB64, 172);
    if (op !== "mlsRecoverScope" && op !== "mlsCreateGroup" && op !== "mlsJoinFromWelcome")
      device.mlsRequireDream(value, stringArg(a.dream, 36));
    return value;
  };
  const commit = () => stringArg(a.commitB64, 349528);
  const tree = () => {
    if (typeof a.treeHash !== "string" || !/^[a-fA-F0-9]{64}$/.test(a.treeHash))
      throw "INVALID_RECORD";
    return a.treeHash;
  };
  switch (op) {
    case "mlsGenerateKeyPackage":
      return JSON.parse(device.mlsGenerateKeyPackage());
    case "mlsGenerateKeyPackages":
      if (!Number.isSafeInteger(a.count) || a.count < 1 || a.count > 64) throw "INVALID_RECORD";
      return JSON.parse(device.mlsGenerateKeyPackages(a.count));
    case "mlsRecoverScope":
      return JSON.parse(device.mlsRecoverScope(gid(), stringArg(a.dream, 36), epoch(a.epoch), tree()));
    case "mlsCreateGroup":
      return JSON.parse(device.mlsCreateScoped(gid(), stringArg(a.dream, 36)));
    case "mlsPrepareAddMember":
      return JSON.parse(device.mlsPrepareAddMember(gid(), stringArg(a.packageB64, 87384)));
    case "mlsPrepareRemoveMember":
      return JSON.parse(device.mlsPrepareRemoveMember(gid(), JSON.stringify(a.target)));
    case "mlsPrepareSelfUpdate":
      return JSON.parse(device.mlsPrepareSelfUpdate(gid()));
    case "mlsConfirmPendingCommit":
      return JSON.parse(device.mlsConfirmPendingCommit(gid(), commit(), epoch(a.epoch), tree()));
    case "mlsDiscardPendingCommit":
      return device.mlsDiscardPendingCommit(gid(), commit());
    case "mlsJoinFromWelcome":
      return JSON.parse(
        device.mlsJoinScoped(stringArg(a.welcomeB64, 349528), gid(), epoch(a.epoch), stringArg(a.dream, 36)),
      );
    case "mlsProcessCommit":
      return JSON.parse(device.mlsProcessCommit(gid(), commit(), tree()));
    case "mlsEncryptApplication":
      return device.mlsEncryptApplication(
        gid(),
        bytes(a.plaintext, 1048576),
        bytes(a.aad ?? new Uint8Array(), 65536),
      );
    case "mlsDecryptApplication":
      return JSON.parse(device.mlsDecryptApplication(gid(), stringArg(a.ciphertextB64, 2796204)));
    case "mlsExportSecret":
      if (!Number.isSafeInteger(a.len) || a.len < 16 || a.len > 64) throw "INVALID_RECORD";
      return device.mlsExportSecret(
        gid(),
        bytes(a.label, 255, 1),
        bytes(a.context ?? new Uint8Array(), 65536),
        a.len,
      );
    case "mlsGroupSummary":
      return JSON.parse(device.mlsGroupSummary(gid()));
    case "mlsLeaveLocal":
      return device.mlsLeaveLocal(gid());
    case "passwordWrapKey":
      return JSON.parse(
        device.passwordWrapKey(
          bytes(a.password, 1024, 1),
          bytes(a.dataKey, 32, 32),
          JSON.stringify(a.scope),
        ),
      );
    case "passwordUnwrapKey":
      return device.passwordUnwrapKey(
        bytes(a.password, 1024, 1),
        JSON.stringify(a.wrapped),
        JSON.stringify(a.scope),
      );
    case "passwordSealPayload":
      return JSON.parse(
        device.passwordSealPayload(
          bytes(a.password, 1024, 1),
          JSON.stringify(a.scope),
          bytes(a.plaintext, 1048576),
        ),
      );
    case "passwordOpenPayload":
      return device.passwordOpenPayload(
        bytes(a.password, 1024, 1),
        JSON.stringify(a.sealed),
        JSON.stringify(a.scope),
      );
    case "syncSealItem":
      return JSON.parse(
        device.syncSealItem(
          bytes(a.keyBytes, 32, 32),
          JSON.stringify(a.scope),
          bytes(a.plaintext, 1048576),
        ),
      );
    case "syncOpenItem":
      if (!a.scope || typeof a.scope !== "object") throw "INVALID_RECORD";
      return device.syncOpenItem(
        bytes(a.keyBytes, 32, 32),
        JSON.stringify(a.packet),
        JSON.stringify(a.scope),
      );
    default:
      throw "UNKNOWN_OPERATION";
  }
}

let cachedDbPromise;
const HOT_VAULT_TTL_MS = 60_000;
let hotVault = null;
let hotVaultTimer = null;

function clearHotVault() {
  if (hotVaultTimer !== null) {
    clearTimeout(hotVaultTimer);
    hotVaultTimer = null;
  }
  if (hotVault) {
    const stale = hotVault;
    hotVault = null;
    try {
      stale.vault.free();
    } catch {
      // ignore double-free on shutdown
    }
  }
}

function scheduleHotVaultExpiry() {
  if (hotVaultTimer !== null) clearTimeout(hotVaultTimer);
  hotVaultTimer = setTimeout(() => {
    hotVaultTimer = null;
    clearHotVault();
  }, HOT_VAULT_TTL_MS);
  hotVaultTimer?.unref?.();
}

async function decryptWrappingKey(prior, scope) {
  return new Uint8Array(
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
}

async function borrowHotVault(prior, scope) {
  const revision = prior.revision ?? 0;
  if (
    hotVault &&
    hotVault.scope === scope &&
    hotVault.generation === prior.generation &&
    hotVault.revision === revision &&
    Date.now() - hotVault.lastUsedMs < HOT_VAULT_TTL_MS
  ) {
    hotVault.lastUsedMs = Date.now();
    scheduleHotVaultExpiry();
    return hotVault;
  }
  clearHotVault();
  const key = await decryptWrappingKey(prior, scope);
  let vault;
  try {
    vault = DeviceVault.resume(prior.identity, key, prior.protectedState);
  } finally {
    key.fill(0);
  }
  const owner = JSON.parse(vault.publicIdentity());
  hotVault = {
    scope,
    generation: prior.generation,
    revision,
    owner,
    vault,
    lastUsedMs: Date.now(),
  };
  scheduleHotVaultExpiry();
  return hotVault;
}

function open() {
  if (!cachedDbPromise) {
    cachedDbPromise = new Promise((resolve, reject) => {
      const request = indexedDB.open("daydream-device-v1", 1);
      request.onupgradeneeded = () => request.result.createObjectStore(store);
      request.onsuccess = () => {
        const db = request.result;
        db.onclose = () => {
          cachedDbPromise = undefined;
          clearHotVault();
        };
        db.onversionchange = () => {
          cachedDbPromise = undefined;
          clearHotVault();
          db.close();
        };
        resolve(db);
      };
      request.onblocked = request.onerror = () => {
        cachedDbPromise = undefined;
        clearHotVault();
        reject(Error("STORAGE"));
      };
    });
  }
  return cachedDbPromise;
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
    const { guardIv, guardSealed } = await sealGuards(root, scope, {});
    return {
      root,
      iv,
      sealed,
      guardIv,
      guardSealed,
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

async function persistHotVault(db, scope, prior, entry, extra = {}) {
  const key = await decryptWrappingKey(prior, scope);
  let protectedState;
  try {
    protectedState = entry.vault.protect(key);
  } finally {
    key.fill(0);
  }
  await commit(db, scope, prior, { ...prior, ...extra, protectedState });
  if (hotVault === entry) {
    entry.revision = (prior.revision ?? 0) + 1;
    entry.lastUsedMs = Date.now();
    scheduleHotVaultExpiry();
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
    if (!prior) {
      clearHotVault();
      await commit(db, scope, undefined, entry);
    }
    return { generation: entry.generation, device: JSON.parse(entry.identity) };
  }
  if (!prior) {
    clearHotVault();
    throw "NO_DEVICE";
  }
  if (prior.generation !== generation) {
    clearHotVault();
    throw "DEVICE_CHANGED";
  }
  if (op === "clear") {
    clearHotVault();
    await commit(db, scope, prior, null);
    return;
  }
  const entry = await borrowHotVault(prior, scope);
  const { vault, owner } = entry;
  if (owner.instanceId !== instance || owner.userId !== user) {
    clearHotVault();
    throw "DEVICE_CHANGED";
  }
  if (mlsOperations.has(op) || passwordOperations.has(op) || syncOperations.has(op)) {
    if (
      !args ||
      typeof args !== "object" ||
      typeof args.deviceId !== "string" ||
      args.deviceId !== owner.deviceId
    )
      throw "DEVICE_CHANGED";
    let result;
    let released = false;
    try {
      if (passwordUnlockOperations.has(op)) {
        const guardKey = guardKeyForScope(owner, args.scope);
        bytes(args.password, 1024, 1);
        const guards = await loadGuards(prior, scope);
        const nowUnix = Math.floor(Date.now() / 1000);
        const existing = guards[guardKey];
        if (
          existing &&
          typeof existing.lockedUntilUnix === "number" &&
          nowUnix < existing.lockedUntilUnix
        ) {
          throw "PASSWORD_LOCKED";
        }
        try {
          result = performSecureDeviceOperation(vault, op, args);
        } catch (unlockError) {
          if (unlockError === "RECOVERY_RESOURCE_LIMIT") throw unlockError;
          const postNow = Math.floor(Date.now() / 1000);
          if (!Object.hasOwn(guards, guardKey) && Object.keys(guards).length >= MAX_GUARD_ENTRIES) {
            for (const [k, g] of Object.entries(guards)) {
              if (!g || (g.consecutiveFailures === 0 && g.lockedUntilUnix <= postNow)) {
                delete guards[k];
              }
            }
            if (Object.keys(guards).length >= MAX_GUARD_ENTRIES) throw "PASSWORD_LOCKED";
          }
          const nextFailures = ((existing?.consecutiveFailures ?? 0) | 0) + 1;
          const delaySecs = backoffDelaySecs(nextFailures);
          guards[guardKey] = {
            consecutiveFailures: nextFailures,
            lockedUntilUnix: postNow + delaySecs,
          };
          const sealedGuard = await sealGuards(prior.root, scope, guards);
          await commit(db, scope, prior, { ...prior, ...sealedGuard });
          if (hotVault === entry) {
            entry.revision = (prior.revision ?? 0) + 1;
            entry.lastUsedMs = Date.now();
            scheduleHotVaultExpiry();
          }
          throw unlockError;
        }
        if (existing && (existing.consecutiveFailures > 0 || existing.lockedUntilUnix > 0)) {
          delete guards[guardKey];
          const sealedGuard = await sealGuards(prior.root, scope, guards);
          await commit(db, scope, prior, { ...prior, ...sealedGuard });
          if (hotVault === entry) {
            entry.revision = (prior.revision ?? 0) + 1;
            entry.lastUsedMs = Date.now();
            scheduleHotVaultExpiry();
          }
        }
        released = true;
        return result;
      }
      if (readOnlySecureOperations.has(op)) {
        result = performSecureDeviceOperation(vault, op, args);
        released = true;
        return result;
      }
      try {
        result = performSecureDeviceOperation(vault, op, args);
        await persistHotVault(db, scope, prior, entry);
      } catch (err) {
        clearHotVault();
        throw err;
      }
      released = true;
      return result;
    } finally {
      if (!released) wipe(result);
      wipe(args.password);
      wipe(args.dataKey);
      wipe(args.plaintext);
      wipe(args.aad);
      wipe(args.label);
      wipe(args.context);
      wipe(args.keyBytes);
    }
  }
  // Immutable object operations never advance the messaging ratchet.
  if (["storageSeal", "storageOpen", "storageShare", "attest", "permit", "delivery"].includes(op))
    return perform(vault, op, args);
  const { request, context } = args;
  const pending = prior.pending.slice();
  const slot = pending.findIndex((v) => v.request === request);
  const tracked = ["send", "grant", "issue"].includes(op);
  if (tracked || op === "ack" || op === "retry") {
    if (typeof request !== "string" || !/^[a-f0-9-]{36}$/.test(request)) throw "INVALID_RECORD";
    if (tracked && slot >= 0) throw "REQUEST_CONFLICT";
    if (tracked && pending.length >= 64) throw "OUTBOX_FULL";
    if (!tracked && slot < 0) throw "MISSING_KEY";
  }
  let result;
  let nextPending = pending;
  try {
    if (op === "ack" || op === "retry") {
      const existing = pending[slot];
      if (JSON.stringify(existing.context) !== JSON.stringify(context) || existing.op !== args.kind)
        throw "REQUEST_CONFLICT";
      if (op === "retry") return existing.value;
      nextPending.splice(slot, 1);
    } else {
      result = perform(vault, op, args);
      if (tracked) nextPending.push({ request, context, op, value: result });
      if (op === "retire") {
        nextPending = pending.filter(
          (item) => item.context?.app !== context.app || item.context?.session !== context.session,
        );
      }
    }
    await persistHotVault(db, scope, prior, entry, { pending: nextPending });
    return result;
  } catch (err) {
    clearHotVault();
    throw err;
  }
}

let serial = Promise.resolve();
self.onmessage = ({ data }) => {
  serial = serial.then(async () => {
    const id = data?.id;
    if (!Number.isSafeInteger(id)) return;
    try {
      await ready;
      const db = await open();
      const value = await execute(db, data);
      if (
        value instanceof Uint8Array &&
        (data.op === "mlsExportSecret" ||
          data.op === "passwordUnwrapKey" ||
          data.op === "passwordOpenPayload" ||
          data.op === "syncOpenItem")
      ) {
        try {
          self.postMessage({ id, ok: true, value }, [value.buffer]);
        } finally {
          if (value.byteLength) value.fill(0);
        }
      } else {
        self.postMessage({ id, ok: true, value });
      }
    } catch (error) {
      self.postMessage({ id, ok: false, code: failures.has(error) ? error : "DEVICE_UNAVAILABLE" });
    } finally {
      if (passwordOperations.has(data?.op)) {
        wipe(data?.args?.password);
        wipe(data?.args?.dataKey);
        wipe(data?.args?.plaintext);
      }
      if (syncOperations.has(data?.op)) {
        wipe(data?.args?.keyBytes);
        wipe(data?.args?.plaintext);
      }
      if (data?.op === "mlsEncryptApplication") {
        wipe(data?.args?.plaintext);
        wipe(data?.args?.aad);
      }
      if (data?.op === "mlsExportSecret") {
        wipe(data?.args?.label);
        wipe(data?.args?.context);
      }
    }
  });
};
