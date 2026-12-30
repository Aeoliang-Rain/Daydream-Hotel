// The device worker validates permissions with the hotel backend. Keep its port private.
import init, { DeviceVault } from "./device.js";

const ready = init();
const failures = new Set([
  "INVALID_RECORD",
  "RECOVERY_RESOURCE_LIMIT",
  "RANDOM_UNAVAILABLE",
  "UNTRUSTED_DEVICE",
  "EXPIRED",
  "MISSING_KEY",
  "REPLAY",
  "INTEGRITY",
  "DEVICE_CHANGED",
  "NO_DEVICE",
  "UNKNOWN_OPERATION",
  "OUTBOX_FULL",
  "ROOM_ACCESS_DENIED",
  "PASSWORD_LOCKED",
]);
const store = "identities";
const MAX_GUARD_ENTRIES = 256;

const mlsOperations = new Set([
  "mlsGenerateKeyPackages",
  "mlsCreateGroup",
  "mlsPrepareAddMember",
  "mlsPrepareRemoveMember",
  "mlsPrepareSelfUpdate",
  "mlsConfirmPendingCommit",
  "mlsDiscardPendingCommit",
  "mlsJoinFromWelcome",
  "mlsProcessCommit",
  "mlsEncryptApplication",
  "mlsDecryptApplication",
  "mlsPrepareDelivery",
  "mlsQueueDelivery",
  "mlsListPendingDeliveries",
  "mlsDiscardDelivery",
  "mlsPendingDelivery",
  "mlsSettleDelivery",
  "mlsPendingMembership",
  "mlsOpenDelivery",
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
  "mlsListPendingDeliveries",
  "mlsPendingDelivery",
  "mlsPendingMembership",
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
  const location = rawScope.location;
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

function performSecureDeviceOperation(device, op, a, managed = false) {
  const gid = () => {
    const value = stringArg(a.groupIdB64, 172);
    if (op !== "mlsCreateGroup" && op !== "mlsJoinFromWelcome") {
      device.mlsRequireDream(value, stringArg(a.dream, 36));
      device.mlsRequireMode(value, managed);
    }
    return value;
  };
  const commit = () => stringArg(a.commitB64, 349528);
  const tree = () => {
    if (typeof a.treeHash !== "string" || !/^[a-fA-F0-9]{64}$/.test(a.treeHash))
      throw "INVALID_RECORD";
    return a.treeHash;
  };
  switch (op) {
    case "mlsGenerateKeyPackages":
      if (!Number.isSafeInteger(a.count) || a.count < 1 || a.count > 64) throw "INVALID_RECORD";
      return JSON.parse(device.mlsGenerateKeyPackages(a.count));
    case "mlsCreateGroup":
      return JSON.parse(managed
        ? device.mlsCreateRoom(gid(), stringArg(a.dream, 36))
        : device.mlsCreateScoped(gid(), stringArg(a.dream, 36)));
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
      return JSON.parse(managed
        ? device.mlsJoinRoom(stringArg(a.welcomeB64, 349528), gid(), epoch(a.epoch), stringArg(a.dream, 36))
        : device.mlsJoinScoped(stringArg(a.welcomeB64, 349528), gid(), epoch(a.epoch), stringArg(a.dream, 36)));
    case "mlsProcessCommit":
      return JSON.parse(device.mlsProcessCommit(gid(), commit(), tree()));
    case "mlsPendingMembership":
      return JSON.parse(device.mlsPendingMembership(gid(), epoch(a.epoch), tree()));
    case "mlsQueueDelivery":
      return JSON.parse(device.mlsQueueDelivery(
        gid(), stringArg(a.id, 36), bytes(a.plaintext, 49152, 1), bytes(a.aad, 512, 1),
        a.fileId === undefined ? undefined : stringArg(a.fileId, 36),
      ));
    case "mlsListPendingDeliveries":
      return JSON.parse(device.mlsListPendingDeliveries(gid()));
    case "mlsDiscardDelivery":
      return device.mlsDiscardDelivery(gid(), stringArg(a.id, 36), stringArg(a.ciphertextB64, 87384));
    case "mlsPendingDelivery":
      return JSON.parse(device.mlsPendingDelivery(gid(), stringArg(a.id, 36)));
    case "mlsSettleDelivery":
      return device.mlsSettleDelivery(gid(), stringArg(a.id, 36), stringArg(a.ciphertextB64, 87384));
    case "mlsPrepareDelivery":
      return JSON.parse(device.mlsPrepareDelivery(
        gid(), bytes(a.plaintext, 49152, 1), bytes(a.aad, 512, 1),
      ));
    case "mlsOpenDelivery":
      return JSON.parse(device.mlsOpenDelivery(gid(), stringArg(a.ciphertextB64, 87384)));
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
    stale.historySources.clear();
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
    historySources: new Map(),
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

// A temporary device never opens IndexedDB. Its sealed vault, password
// guards and pending actions belong to this worker and die with it.
const memory = new Map();
let temporary;
let temporaryScope;
function load(db, scope) {
  if (db === memory) return Promise.resolve(memory.get(scope));
  return new Promise((resolve, reject) => {
    const read = db.transaction(store).objectStore(store).get(scope);
    read.onsuccess = () => resolve(read.result);
    read.onerror = () => reject(Error("STORAGE"));
  });
}

// The vault, pending outputs and replay protection move together. Check both
// the random generation and the revision so another tab cannot revive an old device.
function commit(db, scope, prior, value) {
  if (db === memory) {
    if (memory.get(scope) !== prior) return Promise.reject("DEVICE_CHANGED");
    if (value) memory.set(scope, { ...value, revision: (prior?.revision ?? 0) + 1 });
    else memory.delete(scope);
    return Promise.resolve();
  }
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
    case "attest":
      return device.attest(
        JSON.stringify(args.challenge),
        args.action,
        JSON.stringify(args.target),
        now,
      );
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

async function digestHex(data) {
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest), (n) => n.toString(16).padStart(2, "0")).join("");
}

// The page can relay a request to the browser backend for signing. Only
// the response to this exact, fresh request is an authorization.
async function backendProof(context, port, command, data) {
  if (!context || typeof context !== "string") throw "DEVICE_CHANGED";
  if (port && !(port instanceof MessagePort)) throw "DEVICE_CHANGED";
  let wire = data;
  if (port && command === "roomDevice") {
    // The true Web backend has already checked the full operation locally.
    // The site verifies the signed request without receiving the local
    // transaction, room grant, ciphertext or plaintext hash.
    wire = {
      op: data.op,
      nonce: data.nonce,
      device: data.device,
      args: { groupIdB64: data.args.groupIdB64 },
      ...(data.ref !== undefined ? { ref: true } : {}),
      requestDigest: await digestHex(new TextEncoder().encode(JSON.stringify(data))),
    };
  }
  const body = JSON.stringify({ command, data: wire });
  const headers = {
    "Content-Type": "application/json", "X-Daydream": "4", "X-Daydream-Context": context,
  };
  if (port) {
    const result = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        port.close();
        reject("DEVICE_UNAVAILABLE");
      }, 5000);
      port.onmessage = ({ data }) => {
        clearTimeout(timer);
        port.close();
        resolve(data);
      };
      port.postMessage(data);
    });
    if (result?.body !== body || result.headers?.["X-Daydream-Context"] !== context ||
        typeof result.headers["X-Daydream-Worker"] !== "string") throw "DEVICE_CHANGED";
    for (const name of ["X-Daydream-Worker", "X-Daydream-Route"]) {
      const value = result.headers[name];
      if (typeof value === "string") headers[name] = value;
    }
  }
  const response = await fetch("../client/rpc", {
    method: "POST", body, headers, credentials: "same-origin", cache: "no-store", redirect: "error",
  });
  if (!response.ok) throw "DEVICE_CHANGED";
  return response.json();
}

async function confirmRemoval(prior, context, port) {
  const target = JSON.parse(prior.identity);
  const nonce = crypto.randomUUID();
  const proof = await backendProof(context, port, "clearDevice", { target, nonce });
  const canonical = JSON.stringify(target, Object.keys(target).sort());
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical));
  const fingerprint = Array.from(new Uint8Array(hash), (v) => v.toString(16).padStart(2, "0")).join("");
  if (proof.nonce !== nonce || proof.cleared !== target.deviceId || proof.fingerprint !== fingerprint)
    throw "DEVICE_CHANGED";
}

// A group retained in the vault establishes scope, never the authority for
// a new request. Every MLS operation requires a live business transaction.
const invocationFields = new Set([
  "dream", "source", "digest", "version", "hostSdkVersion", "sdk", "protocolVersion",
  "manifestVersion", "epoch", "dreamCall", "ref", "session", "device", "ticket", "permission",
]);
const managedOnly = new Set([
  "mlsListPendingDeliveries", "mlsDiscardDelivery",
  "permit", "mlsQueueDelivery", "mlsPendingDelivery", "mlsSettleDelivery", "mlsPendingMembership",
]);
const explicitOnly = new Set([
  "mlsPrepareSelfUpdate", "mlsPrepareDelivery", "mlsEncryptApplication",
  "mlsDecryptApplication", "mlsExportSecret",
]);
const reviewOutput = new Set([
  "mlsPrepareDelivery", "mlsQueueDelivery", "mlsPendingDelivery", "mlsPendingMembership",
]);
const reviewCommit = new Set(["mlsPrepareAddMember", "mlsPrepareRemoveMember", "mlsPrepareSelfUpdate"]);

function roomInput({ op, args: a, business: b }, owner, managed) {
  if (!b || Object.keys(b).some((field) => !invocationFields.has(field)) ||
      typeof b.dreamCall !== "string" || !b.dreamCall || b.device !== owner.deviceId ||
      typeof b.dream !== "string" || !b.dream || !a || typeof a !== "object" ||
      (op !== "permit" && a.dream !== b.dream) ||
      (managed ? explicitOnly.has(op) : managedOnly.has(op))) throw "ROOM_ACCESS_DENIED";
  if (a.historySource !== undefined &&
      (managed || op !== "mlsOpenDelivery" || a.historySource !== true)) throw "ROOM_ACCESS_DENIED";
  // Never authorize bytes another thread can change while the backend responds.
  for (const key of ["plaintext", "aad", "label", "context"]) {
    if (a[key] !== undefined && !(a[key]?.buffer instanceof ArrayBuffer)) throw "INVALID_RECORD";
  }
  if (op === "permit") return { challenge: a.challenge, approved: a.approved };
  if (op === "mlsGenerateKeyPackages") return { count: a.count };
  const groupIdB64 = stringArg(a.groupIdB64, 172);
  const { id, epoch, commitB64, treeHash, ciphertextB64 } = a;
  switch (op) {
    case "mlsCreateGroup":
    case "mlsListPendingDeliveries":
    case "mlsGroupSummary":
    case "mlsLeaveLocal":
    case "mlsPrepareSelfUpdate":
    case "mlsEncryptApplication":
    case "mlsDecryptApplication":
    case "mlsPrepareDelivery":
      return { groupIdB64 };
    case "mlsExportSecret": {
      const label = String.fromCharCode(...bytes(a.label, 12, 12));
      if (label !== "ddh-snapshot" || a.len !== 32) throw "ROOM_ACCESS_DENIED";
      return {
        groupIdB64, labelB64: btoa(label),
        contextB64: btoa(String.fromCharCode(...bytes(a.context, 8, 8))), len: a.len,
      };
    }
    case "mlsJoinFromWelcome":
      return { groupIdB64, welcomeB64: a.welcomeB64, epoch };
    case "mlsPrepareAddMember":
      return { groupIdB64, packageB64: a.packageB64 };
    case "mlsPrepareRemoveMember":
      return { groupIdB64, target: a.target };
    case "mlsConfirmPendingCommit":
      return { groupIdB64, commitB64, treeHash, epoch };
    case "mlsDiscardPendingCommit":
      return { groupIdB64, commitB64 };
    case "mlsProcessCommit":
      return { groupIdB64, commitB64, treeHash };
    case "mlsPendingMembership":
      return { groupIdB64, epoch, treeHash };
    case "mlsQueueDelivery":
      return { groupIdB64, id, ...(a.fileId === undefined ? {} : { fileId: a.fileId }) };
    case "mlsPendingDelivery":
      return { groupIdB64, id };
    case "mlsSettleDelivery":
    case "mlsDiscardDelivery":
      return { groupIdB64, id, ciphertextB64 };
    case "mlsOpenDelivery":
      return { groupIdB64, ciphertextB64, ...(a.historySource ? { historySource: true } : {}) };
    default:
      throw "ROOM_ACCESS_DENIED";
  }
}

// One authenticated history source per dispatch, in this hot vault only.
// The history sharing proof contains delivery coordinates, not a copy or
// digest of the historical plaintext. Displaying a message is a separate action.
function sourceKey({ context, business: b }) {
  return JSON.stringify([
    context, b.device, b.dream, b.source, b.digest, b.version, b.epoch, b.dreamCall,
  ]);
}

async function rememberSource(entry, data, opened) {
  const sources = entry.historySources;
  const key = sourceKey(data);
  if (sources.has(key)) throw "ROOM_ACCESS_DENIED";
  const plain = Uint8Array.from(atob(opened.plaintextB64), (v) => v.charCodeAt(0));
  try {
    // Bound retained references even if a dispatch is cancelled before sending.
    if (sources.size >= 16) sources.delete(sources.keys().next().value);
    sources.set(key, {
      aadB64: opened.aadB64, digest: await digestHex(plain), expires: Date.now() + 90_000,
    });
  } finally {
    plain.fill(0);
  }
}

async function bindDelivery(entry, data, args) {
  const aad = String.fromCharCode(...bytes(data.args.aad, 512, 1));
  const plaintext = bytes(data.args.plaintext, 49152, 1);
  args.aadB64 = btoa(aad);
  if (data.op === "mlsPrepareDelivery") {
    const key = sourceKey(data);
    const source = entry.historySources.get(key);
    const coords = JSON.parse(aad);
    if (!Array.isArray(coords) || coords.length !== 6 ||
        coords[0] !== "daydream.delivery/1") throw "ROOM_ACCESS_DENIED";
    const [kind, group, route, , sourceId, target] = coords;
    if (source || sourceId !== null || target !== null) {
      entry.historySources.delete(key);
      if (!source || Date.now() >= source.expires ||
          typeof sourceId !== "string" || typeof target !== "string" ||
          source.aadB64 !== btoa(JSON.stringify([kind, group, route, sourceId, null, null])) ||
          source.digest !== await digestHex(plaintext)) throw "ROOM_ACCESS_DENIED";
      args.historySource = true;
      return;
    }
  }
  args.plaintextHash = await digestHex(plaintext);
}

async function verifyDevice(data, args, entry, result) {
  const { business, op, authorization, context } = data;
  // A raw snapshot key may only go to a local business layer. The browser
  // backend signs the operation over its own port. Compatibility sessions
  // send results to a remote business layer and cannot request this output.
  if (op === "mlsExportSecret" && !authorization) throw "ROOM_ACCESS_DENIED";
  const device = business.device;
  const nonce = crypto.randomUUID();
  if (op === "mlsEncryptApplication") {
    args.plaintextHash = await digestHex(bytes(data.args.plaintext, 1048576));
    args.aadHash = await digestHex(bytes(data.args.aad ?? new Uint8Array(), 65536));
  }
  if (op === "mlsDecryptApplication") {
    const ciphertext = stringArg(data.args.ciphertextB64, 2796204);
    args.ciphertextHash = await digestHex(new TextEncoder().encode(ciphertext));
  }
  if (op === "mlsPrepareDelivery" || op === "mlsQueueDelivery")
    await bindDelivery(entry, data, args);
  if (reviewCommit.has(op) && result) {
    const { commitB64, nextTreeHashHex, expectedEpoch, welcomeB64 } = result;
    args.bundle = {
      commitB64, nextTreeHashHex, expectedEpoch, ...(welcomeB64 ? { welcomeB64 } : {}),
    };
  }
  if (op === "mlsPendingMembership" && result) {
    const { bundle, addedDevices, removedDevices } = result;
    args.pending = {
      commitB64: bundle.commitB64, nextTreeHash: bundle.nextTreeHashHex,
      addedDevices, removedDevices, ...(bundle.welcomeB64 ? { welcomeB64: bundle.welcomeB64 } : {}),
    };
  }
  if ((op === "mlsPrepareDelivery" || op === "mlsQueueDelivery" || op === "mlsPendingDelivery") && result)
    args.delivery = result;
  const proof = await backendProof(context, authorization, "roomDevice", {
    ...business, op, nonce, device, args,
  });
  if (!proof || proof.approved !== true || proof.nonce !== nonce || proof.op !== op ||
      proof.device !== device || proof.groupIdB64 !== args.groupIdB64) throw "ROOM_ACCESS_DENIED";
}

async function execute(db, data) {
  const { instance, user, generation, op, args = {}, context: login, business } = data;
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
    if (db !== memory) await confirmRemoval(prior, login, args?.port);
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
  const managed = !!business && Object.hasOwn(business, "session");
  if (managed && op !== "permit" && !mlsOperations.has(op)) throw "ROOM_ACCESS_DENIED";
  if (op === "permit") await verifyDevice(data, roomInput(data, owner, managed), entry);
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
      const proofArgs = mlsOperations.has(op) ? roomInput(data, owner, managed) : null;
      const staged = reviewOutput.has(op) || (!managed && reviewCommit.has(op));
      if (proofArgs && !staged) await verifyDevice(data, proofArgs, entry);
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
        result = performSecureDeviceOperation(vault, op, args, managed);
        if (proofArgs && staged) await verifyDevice(data, proofArgs, entry, result);
        released = true;
        return result;
      }
      try {
        result = performSecureDeviceOperation(vault, op, args, managed);
        if (proofArgs && staged) await verifyDevice(data, proofArgs, entry, result);
        if (op === "mlsOpenDelivery" && args.historySource) await rememberSource(entry, data, result);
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
  return perform(vault, op, args);
}

let serial = Promise.resolve();
self.onmessage = ({ data }) => {
  serial = serial.then(async () => {
    const id = data?.id;
    if (!Number.isSafeInteger(id)) return;
    try {
      await ready;
      const useMemory = data.temporary !== false;
      if (temporary === undefined) temporary = useMemory;
      if (temporary !== useMemory) throw "DEVICE_CHANGED";
      if (temporary) {
        if (typeof data.context !== "string" || !data.context || data.context.length > 256)
          throw "DEVICE_CHANGED";
        const scope = JSON.stringify([data.context, data.instance, data.user]);
        temporaryScope ??= scope;
        if (temporaryScope !== scope) throw "DEVICE_CHANGED";
        if (data.op === "attest" || data.op === "clear") throw "UNTRUSTED_DEVICE";
      }
      const db = temporary ? memory : await open();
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
      if (data?.authorization instanceof MessagePort) data.authorization.close();
      if (passwordOperations.has(data?.op)) {
        wipe(data?.args?.password);
        wipe(data?.args?.dataKey);
        wipe(data?.args?.plaintext);
      }
      if (syncOperations.has(data?.op)) {
        wipe(data?.args?.keyBytes);
        wipe(data?.args?.plaintext);
      }
      if (data?.op === "mlsEncryptApplication" || data?.op === "mlsPrepareDelivery" ||
          data?.op === "mlsQueueDelivery") {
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
