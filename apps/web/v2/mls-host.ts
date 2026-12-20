import {
  type MlsAccepted,
  type MlsCommit,
  type MlsCommitBundle,
  type MlsCommitDriver,
  type MlsGroupSummary,
  type MlsHistoryMode,
  type MlsKeyPackage,
  type MlsMemberIdentity,
  type SecureRequest,
  createMlsClient,
} from "../../../platform/sdk/src/e2ee";
import type { Identity } from "./device-host";

export type LocalVaultOp = <T>(op: string, args: unknown) => Promise<T>;

export type MlsDecryptedMessage = {
  sender: MlsMemberIdentity;
  epoch: number;
  plaintextB64: string;
};

export type MlsHostOptions = {
  controlCall: SecureRequest;
  localOp: LocalVaultOp;
  trustedDevices: () => Promise<readonly { device: Identity; state: string }[]>;
  minKeyPackages?: number;
  replenishBatch?: number;
};

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function groupIdUuidToB64(groupId: string): string {
  if (!UUID_RE.test(groupId)) throw Error("INVALID_MLS_GROUP");
  const hex = groupId.replaceAll("-", "");
  let binary = "";
  for (let i = 0; i < hex.length; i += 2) {
    binary += String.fromCharCode(Number.parseInt(hex.slice(i, i + 2), 16));
  }
  return btoa(binary);
}

export function encodeU64Be(value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0) throw Error("INVALID_MLS_EPOCH");
  const out = new Uint8Array(8);
  let n = BigInt(value);
  for (let i = 7; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

function toByteArray(data: Uint8Array): number[] {
  return Array.from(data);
}

export function createMlsHostSession(options: MlsHostOptions) {
  const mls = createMlsClient(options.controlCall);
  const minKeyPackages = options.minKeyPackages ?? 8;
  const replenishBatch = options.replenishBatch ?? 16;
  let knownAvailableKeyPackages: number | null = null;

  async function ensureKeyPackages(
    force = false,
  ): Promise<{ inserted: number; available: number }> {
    if (
      !force &&
      knownAvailableKeyPackages !== null &&
      knownAvailableKeyPackages >= minKeyPackages
    ) {
      return { inserted: 0, available: knownAvailableKeyPackages };
    }
    const generated: string[] = [];
    for (let i = 0; i < replenishBatch; i++) {
      const kp = await options.localOp<{ packageB64: string }>("mlsGenerateKeyPackage", {});
      if (!kp || typeof kp.packageB64 !== "string" || !kp.packageB64) {
        throw Error("MLS_KEY_PACKAGE_INVALID");
      }
      generated.push(kp.packageB64);
    }
    const published = await mls.publishKeyPackages(generated);
    knownAvailableKeyPackages = published.available;
    return published;
  }

  function noteKeyPackageConsumed() {
    if (knownAvailableKeyPackages !== null && knownAvailableKeyPackages > 0) {
      knownAvailableKeyPackages -= 1;
    }
  }

  function makeDriver(
    groupIdB64: string,
    prepare: () => ReturnType<MlsCommitDriver["prepare"]>,
  ): MlsCommitDriver {
    return {
      prepare,
      confirm: (bundle: MlsCommitBundle, accepted: MlsAccepted) =>
        options.localOp<MlsGroupSummary>("mlsConfirmPendingCommit", {
          groupIdB64,
          commitB64: bundle.commitB64,
          epoch: accepted.epoch,
          treeHash: accepted.treeHash,
        }),
      discard: async (bundle: MlsCommitBundle) => {
        await options.localOp<void>("mlsDiscardPendingCommit", {
          groupIdB64,
          commitB64: bundle.commitB64,
        });
      },
      replay: (commit: MlsCommit) =>
        options.localOp<MlsGroupSummary | null>("mlsProcessCommit", {
          groupIdB64,
          commitB64: commit.commitB64,
          treeHash: commit.treeHash,
        }),
    };
  }

  async function createGroup(groupId: string) {
    const groupIdB64 = groupIdUuidToB64(groupId);
    const localSummary = await options.localOp<MlsGroupSummary>("mlsCreateGroup", { groupIdB64 });
    const created = await mls.createGroup(groupId, localSummary.treeHashHex);
    await ensureKeyPackages();
    return { ...created, groupIdB64, summary: localSummary };
  }

  async function syncCommits(groupId: string, afterEpoch?: number) {
    const groupIdB64 = groupIdUuidToB64(groupId);
    let cursor = afterEpoch;
    if (cursor === undefined) {
      const current = await options.localOp<MlsGroupSummary>("mlsGroupSummary", { groupIdB64 });
      cursor = current.epoch;
    }
    let applied = 0;
    let latestSummary: MlsGroupSummary | null = null;
    while (true) {
      const commits = await mls.fetchCommits(groupId, cursor);
      if (!commits.length) break;
      for (const commit of commits) {
        const next = await options.localOp<MlsGroupSummary | null>("mlsProcessCommit", {
          groupIdB64,
          commitB64: commit.commitB64,
          treeHash: commit.treeHash,
        });
        if (next === null) {
          await options.localOp<void>("mlsLeaveLocal", { groupIdB64 }).catch(() => {});
          throw Error("MLS_MEMBER_REMOVED");
        }
        latestSummary = next;
        cursor = commit.epoch;
        applied += 1;
      }
      if (commits.length < 128) break;
    }
    return { epoch: cursor, applied, summary: latestSummary };
  }

  async function syncWelcomes() {
    const welcomes = await mls.fetchWelcomes();
    const joined: { groupId: string; epoch: number; summary: MlsGroupSummary }[] = [];
    for (const welcome of welcomes) {
      const groupIdB64 = groupIdUuidToB64(welcome.groupId);
      const summary = await options.localOp<MlsGroupSummary>("mlsJoinFromWelcome", {
        welcomeB64: welcome.welcomeB64,
        groupIdB64,
        epoch: welcome.epoch,
      });
      await mls.ackWelcome(welcome.id);
      noteKeyPackageConsumed();
      const caughtUp = await syncCommits(welcome.groupId, summary.epoch);
      joined.push({
        groupId: welcome.groupId,
        epoch: caughtUp.epoch,
        summary: caughtUp.summary ?? summary,
      });
    }
    await ensureKeyPackages();
    return joined;
  }

  async function addMember(
    groupId: string,
    targetDeviceId: string,
    historyMode: MlsHistoryMode = "after_join",
  ) {
    const groupIdB64 = groupIdUuidToB64(groupId);
    return mls.commitWithRetry(
      groupId,
      makeDriver(groupIdB64, async () => {
        const kp: MlsKeyPackage = await mls.claimKeyPackage(targetDeviceId);
        const bundle = await options.localOp<MlsCommitBundle>("mlsPrepareAddMember", {
          groupIdB64,
          packageB64: kp.packageB64,
        });
        return {
          bundle,
          addedDevices: [
            {
              travelerId: kp.travelerId,
              deviceId: kp.deviceId,
              historyMode,
            },
          ],
        };
      }),
    );
  }

  async function removeMember(groupId: string, target: MlsMemberIdentity) {
    const groupIdB64 = groupIdUuidToB64(groupId);
    return mls.commitWithRetry(
      groupId,
      makeDriver(groupIdB64, async () => {
        const bundle = await options.localOp<MlsCommitBundle>("mlsPrepareRemoveMember", {
          groupIdB64,
          target,
        });
        return {
          bundle,
          removedDevices: [target.deviceId],
        };
      }),
    );
  }

  async function selfUpdate(groupId: string) {
    const groupIdB64 = groupIdUuidToB64(groupId);
    return mls.commitWithRetry(
      groupId,
      makeDriver(groupIdB64, async () => {
        const bundle = await options.localOp<MlsCommitBundle>("mlsPrepareSelfUpdate", {
          groupIdB64,
        });
        return { bundle };
      }),
    );
  }

  async function enforcePreSendPcs(
    groupId: string,
    explicitRevokedDeviceIds: readonly string[] = [],
  ): Promise<string[]> {
    const groupIdB64 = groupIdUuidToB64(groupId);
    const summary = await options.localOp<MlsGroupSummary>("mlsGroupSummary", { groupIdB64 });
    const directory = await options.trustedDevices();
    const trustedOwnIds = new Set<string>();
    const ownUserIds = new Set<string>();
    const revokedIds = new Set<string>(explicitRevokedDeviceIds);
    for (const entry of directory) {
      ownUserIds.add(entry.device.userId);
      if (entry.state === "trusted" && !entry.device.revokedAt) {
        trustedOwnIds.add(entry.device.deviceId);
      } else {
        revokedIds.add(entry.device.deviceId);
      }
    }
    const toRemove = summary.members.filter(
      (member) =>
        revokedIds.has(member.deviceId) ||
        (ownUserIds.has(member.userId) && !trustedOwnIds.has(member.deviceId)),
    );
    const removed: string[] = [];
    for (const member of toRemove) {
      await removeMember(groupId, member);
      removed.push(member.deviceId);
    }
    return removed;
  }

  async function encryptMessage(
    groupId: string,
    plaintext: Uint8Array,
    aad: Uint8Array = new Uint8Array(),
    revokedDeviceIds: readonly string[] = [],
  ): Promise<{ ciphertextB64: string; evictedDevices: string[] }> {
    const evictedDevices = await enforcePreSendPcs(groupId, revokedDeviceIds);
    const groupIdB64 = groupIdUuidToB64(groupId);
    const ciphertextB64 = await options.localOp<string>("mlsEncryptApplication", {
      groupIdB64,
      plaintext: toByteArray(plaintext),
      aad: toByteArray(aad),
    });
    return { ciphertextB64, evictedDevices };
  }

  async function decryptMessage(
    groupId: string,
    ciphertextB64: string,
  ): Promise<MlsDecryptedMessage> {
    const groupIdB64 = groupIdUuidToB64(groupId);
    return options.localOp<MlsDecryptedMessage>("mlsDecryptApplication", {
      groupIdB64,
      ciphertextB64,
    });
  }

  async function exportSnapshotKey(groupId: string, epoch: number): Promise<Uint8Array> {
    const groupIdB64 = groupIdUuidToB64(groupId);
    const label = new TextEncoder().encode("ddh-snapshot");
    const context = encodeU64Be(epoch);
    const raw = await options.localOp<number[] | Uint8Array>("mlsExportSecret", {
      groupIdB64,
      label: toByteArray(label),
      context: toByteArray(context),
      len: 32,
    });
    return raw instanceof Uint8Array ? raw : Uint8Array.from(raw);
  }

  function groupSummary(groupId: string) {
    return options.localOp<MlsGroupSummary>("mlsGroupSummary", {
      groupIdB64: groupIdUuidToB64(groupId),
    });
  }

  return Object.freeze({
    control: mls,
    ensureKeyPackages,
    createGroup,
    syncWelcomes,
    syncCommits,
    addMember,
    removeMember,
    selfUpdate,
    enforcePreSendPcs,
    encryptMessage,
    decryptMessage,
    exportSnapshotKey,
    groupSummary,
  });
}
