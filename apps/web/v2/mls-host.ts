import {
  type MlsAccepted,
  type MlsCommit,
  type MlsCommitBundle,
  type MlsCommitDriver,
  type MlsGroupSummary,
  type MlsHistoryMode,
  type MlsKeyPackage,
  type MlsMemberIdentity,
  type MlsPrepared,
  type SecureRequest,
  createMlsClient,
} from "../../../platform/sdk/src/e2ee";
import type { Identity } from "./device-host";
import { createMailbox } from "./mls-mailbox";

export type LocalVaultOp = <T>(op: string, args: unknown) => Promise<T>;

export type MlsDecryptedMessage = {
  sender: MlsMemberIdentity;
  epoch: number;
  plaintextB64: string;
};

export type MlsHostOptions = {
  controlCall: SecureRequest;
  localOp: LocalVaultOp;
  currentDevice?: () => Promise<MlsMemberIdentity>;
  trustedDevices: () => Promise<readonly { device: Identity; state: string }[]>;
  minKeyPackages?: number;
  replenishBatch?: number;
  /** The hotel confirms this one room and device before dispatching its control operations. */
  managedRoom?: string;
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

// These hints can outlive a dispatch on one device. Keep the transport,
// ticket and any pending Welcome reader private to the current dispatch.
export function createMlsHostHints() {
  return {
    available: null as number | null,
    revoked: new Map<string, Set<string>>(),
  };
}

export function createMlsHostSession(options: MlsHostOptions, hints = createMlsHostHints()) {
  const mls = createMlsClient(options.controlCall);
  const minKeyPackages = options.minKeyPackages ?? 8;
  const replenishBatch = options.replenishBatch ?? 16;
  const knownRevokedByGroup = hints.revoked;

  function noteRevokedDevices(groupId: string, deviceIds?: readonly string[]) {
    if (!deviceIds?.length) return;
    let bucket = knownRevokedByGroup.get(groupId);
    if (!bucket) {
      bucket = new Set();
      knownRevokedByGroup.set(groupId, bucket);
    }
    for (const id of deviceIds) {
      if (typeof id === "string" && id.length > 0) bucket.add(id);
    }
  }

  async function ensureKeyPackages(
    force = false,
  ): Promise<{ inserted: number; available: number }> {
    if (!force && hints.available !== null && hints.available >= minKeyPackages) {
      return { inserted: 0, available: hints.available };
    }
    const batch = await options.localOp<{ packages: { packageB64: string }[] }>(
      "mlsGenerateKeyPackages",
      { count: replenishBatch },
    );
    if (!batch || !Array.isArray(batch.packages) || batch.packages.length !== replenishBatch) {
      throw Error("MLS_KEY_PACKAGE_INVALID");
    }
    const generated: string[] = [];
    for (const kp of batch.packages) {
      if (!kp || typeof kp.packageB64 !== "string" || !kp.packageB64) {
        throw Error("MLS_KEY_PACKAGE_INVALID");
      }
      generated.push(kp.packageB64);
    }
    const published = await mls.publishKeyPackages(generated);
    hints.available = published.available;
    return published;
  }

  function noteKeyPackageConsumed() {
    if (hints.available !== null && hints.available > 0) hints.available--;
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
    // A lost create request can leave a persisted local founder at epoch zero.
    // Only the uninitialized, approved room can resume that exact creation.
    const existing =
      options.managedRoom === groupId
        ? await groupSummary(groupId).catch(() => undefined)
        : undefined;
    const localSummary =
      existing ?? (await options.localOp<MlsGroupSummary>("mlsCreateGroup", { groupIdB64 }));
    if (options.managedRoom) {
      const self = await device();
      const [founder] = localSummary.members;
      if (
        options.managedRoom !== groupId ||
        localSummary.groupIdB64 !== groupIdB64 ||
        localSummary.epoch !== 0 ||
        localSummary.members.length !== 1 ||
        founder?.deviceId !== self.deviceId ||
        founder.userId !== self.userId ||
        founder.instanceId !== self.instanceId
      )
        throw Error("MLS_ACCESS_DENIED");
    }
    const created = await mls.createGroup(groupId, localSummary.treeHashHex);
    if (
      created?.groupId?.toLowerCase() !== groupId.toLowerCase() ||
      created.epoch !== localSummary.epoch ||
      created.treeHash?.toLowerCase() !== localSummary.treeHashHex.toLowerCase()
    )
      throw Error("INVALID_MLS_RESPONSE");
    if (!options.managedRoom) await ensureKeyPackages();
    return { ...created, groupIdB64, summary: localSummary };
  }

  async function syncCommits(groupId: string, afterEpoch?: number) {
    const groupIdB64 = groupIdUuidToB64(groupId);
    let cursor = afterEpoch;
    if (cursor === undefined) {
      const current = await groupSummary(groupId);
      cursor = current.epoch;
    }
    let applied = 0;
    let pages = 0;
    let latestSummary: MlsGroupSummary | null = null;
    while (true) {
      if (options.managedRoom && ++pages > 32) throw Error("MLS_RETRY_EXHAUSTED");
      const page = await mls.fetchCommitsPage(groupId, cursor);
      noteRevokedDevices(groupId, page.revokedDeviceIds);
      const { commits } = page;
      if (!commits.length) {
        if (page.hasMore) throw Error("INVALID_MLS_RESPONSE");
        break;
      }
      for (const commit of commits) {
        if (commit.epoch !== cursor + 1) throw Error("MLS_COMMIT_GAP");
        const next = await options.localOp<MlsGroupSummary | null>("mlsProcessCommit", {
          groupIdB64,
          commitB64: commit.commitB64,
          treeHash: commit.treeHash,
        });
        if (next === null) {
          knownRevokedByGroup.delete(groupId);
          // mlsProcessCommit removed the local membership atomically.
          throw Error("MLS_MEMBER_REMOVED");
        }
        if (
          next.groupIdB64 !== groupIdB64 ||
          next.epoch !== commit.epoch ||
          next.treeHashHex.toLowerCase() !== commit.treeHash.toLowerCase()
        )
          throw Error("INVALID_MLS_RESPONSE");
        latestSummary = next;
        cursor = commit.epoch;
        applied += 1;
      }
      if (page.hasMore === false) break;
    }
    return { epoch: cursor, applied, summary: latestSummary };
  }

  let joining: ReturnType<typeof drainWelcomes> | undefined;
  function syncWelcomes() {
    joining ??= drainWelcomes().finally(() => {
      joining = undefined;
    });
    return joining;
  }

  function sameDevice(member: MlsMemberIdentity, self: MlsMemberIdentity) {
    return (
      member?.instanceId === self.instanceId &&
      member.userId === self.userId &&
      member.deviceId === self.deviceId
    );
  }

  function checkMembership(summary: MlsGroupSummary, groupIdB64: string, self: MlsMemberIdentity) {
    if (
      summary?.groupIdB64 !== groupIdB64 ||
      !Number.isSafeInteger(summary.epoch) ||
      summary.epoch < 0 ||
      !Array.isArray(summary.members) ||
      !summary.members.some((m) => sameDevice(m, self))
    )
      throw Error("MLS_ACCESS_DENIED");
  }

  async function drainWelcomes(allowed?: ReadonlySet<string>) {
    const welcomes = await mls.fetchWelcomes();
    if (options.managedRoom && welcomes.length > 1) throw Error("INVALID_MLS_RESPONSE");
    const joined: { groupId: string; epoch: number; summary: MlsGroupSummary }[] = [];
    const seen = new Set<string>();
    let pending = 0;
    let quarantined = 0;
    for (const welcome of welcomes) {
      if (allowed && !allowed.has(welcome?.groupId)) continue;
      if (options.managedRoom && welcome?.groupId !== options.managedRoom)
        throw Error("MLS_ACCESS_DENIED");
      if (
        !welcome ||
        typeof welcome.id !== "string" ||
        !UUID_RE.test(welcome.id) ||
        typeof welcome.groupId !== "string" ||
        !UUID_RE.test(welcome.groupId) ||
        !Number.isSafeInteger(welcome.epoch) ||
        welcome.epoch < 1 ||
        typeof welcome.welcomeB64 !== "string" ||
        !welcome.welcomeB64 ||
        welcome.welcomeB64.length > 349528
      ) {
        quarantined++;
        continue;
      }
      if (seen.has(welcome.id)) continue;
      seen.add(welcome.id);
      const groupIdB64 = groupIdUuidToB64(welcome.groupId);
      try {
        // The scoped vault replaces a stale membership atomically. When an
        // earlier join persisted but its ACK was lost, only catch up and ACK.
        const self = await device();
        let summary = await options
          .localOp<MlsGroupSummary>("mlsGroupSummary", { groupIdB64 })
          .catch(() => undefined);
        if (summary) checkMembership(summary, groupIdB64, self);
        if (!summary || summary.epoch < welcome.epoch) {
          summary = await options.localOp<MlsGroupSummary>("mlsJoinFromWelcome", {
            welcomeB64: welcome.welcomeB64,
            groupIdB64,
            epoch: welcome.epoch,
          });
          checkMembership(summary, groupIdB64, self);
          if (summary.epoch !== welcome.epoch) throw Error("INVALID_MLS_RESPONSE");
          noteKeyPackageConsumed();
        }
        const caughtUp = await syncCommits(welcome.groupId, summary.epoch);
        const current = caughtUp.summary ?? summary;
        if (caughtUp.summary) checkMembership(caughtUp.summary, groupIdB64, self);
        if (!sameDevice(await device(), self)) throw Error("MLS_ACCESS_DENIED");
        if ((await mls.ackWelcome(welcome.id))?.completed !== true)
          throw Error("INVALID_MLS_RESPONSE");
        joined.push({ groupId: welcome.groupId, epoch: caughtUp.epoch, summary: current });
      } catch (error) {
        if (options.managedRoom) throw error;
        if (
          error instanceof Error &&
          [
            "MLS_MEMBER_REMOVED",
            "MLS_ACCESS_DENIED",
            "UNTRUSTED_DEVICE",
            "INVALID_MLS_RESPONSE",
            "INVALID_RECORD",
            "REPLAY",
            "INTEGRITY",
          ].includes(error.message)
        ) {
          quarantined++;
        } else {
          pending++;
        }
      }
    }
    if (!options.managedRoom) await ensureKeyPackages();
    return { joined, pending, quarantined };
  }

  async function addMember(
    groupId: string,
    targetDeviceId: string,
    historyMode: MlsHistoryMode = "after_join",
    expectedUser?: string,
  ) {
    const groupIdB64 = groupIdUuidToB64(groupId);
    return mls.commitWithRetry(
      groupId,
      makeDriver(groupIdB64, async () => {
        const kp: MlsKeyPackage = await mls.claimKeyPackage(targetDeviceId);
        if (kp.deviceId !== targetDeviceId || (expectedUser && kp.travelerId !== expectedUser))
          throw Error("INVALID_MLS_RESPONSE");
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

  async function resumeMembership(groupId: string, pending: MlsPrepared) {
    if (options.managedRoom !== groupId) throw Error("MLS_ACCESS_DENIED");
    let submitted = false;
    return mls.commitWithRetry(
      groupId,
      makeDriver(groupIdUuidToB64(groupId), async () => {
        // Replay the original bytes once. A competing commit requires a new
        // room status and fresh check of the approved device roster.
        if (submitted) throw Error("ROSTER_CHANGED");
        submitted = true;
        return pending;
      }),
    );
  }

  async function removeMember(
    groupId: string,
    target: MlsMemberIdentity,
    remaining?: ReadonlySet<string>,
  ) {
    const groupIdB64 = groupIdUuidToB64(groupId);
    let prepared = false;
    return mls.commitWithRetry(
      groupId,
      makeDriver(groupIdB64, async () => {
        // A conflict may have changed membership. A new commit requires a
        // fresh hotel status, even for a target approved on the last epoch.
        if (remaining && prepared) {
          const status = await mls.groupStatus(groupId);
          const updated = new Set(status.revokedDeviceIds);
          if (
            updated.size !== remaining.size ||
            updated.size !== status.revokedDeviceIds.length ||
            status.revokedDeviceIds.some((device) => !remaining.has(device))
          )
            throw Error("MLS_ACCESS_DENIED");
        }
        prepared = true;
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
    let summary = await groupSummary(groupId);
    const [directory, serverStatus] = await Promise.all([
      options.trustedDevices(),
      mls.groupStatus(groupId),
    ]);
    noteRevokedDevices(groupId, serverStatus.revokedDeviceIds);
    if (serverStatus.epoch > summary.epoch) {
      const synced = await syncCommits(groupId, summary.epoch);
      summary =
        synced.summary ??
        (await options.localOp<MlsGroupSummary>("mlsGroupSummary", { groupIdB64 }));
    }
    const trustedOwnIds = new Set<string>();
    const ownUserIds = new Set<string>();
    const revokedIds = new Set<string>([
      ...explicitRevokedDeviceIds,
      ...(knownRevokedByGroup.get(groupId) ?? []),
      ...serverStatus.revokedDeviceIds,
    ]);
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
    // Directory gaps and caller hints can stop a send, but only the
    // authenticated group status can authorize a membership change.
    const verified = new Set(serverStatus.revokedDeviceIds);
    if (
      serverStatus.epoch !== summary.epoch ||
      verified.size > 256 ||
      verified.size !== serverStatus.revokedDeviceIds.length ||
      verified.size !== toRemove.length ||
      new Set(toRemove.map((member) => member.deviceId)).size !== toRemove.length ||
      toRemove.some((member) => !verified.has(member.deviceId))
    )
      throw Error("MLS_ACCESS_DENIED");
    const removed: string[] = [];
    for (const member of toRemove) {
      await removeMember(groupId, member, verified);
      verified.delete(member.deviceId);
      removed.push(member.deviceId);
      knownRevokedByGroup.get(groupId)?.delete(member.deviceId);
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
    const plainCopy = new Uint8Array(plaintext);
    const aadCopy = new Uint8Array(aad);
    try {
      const ciphertextB64 = await options.localOp<string>("mlsEncryptApplication", {
        groupIdB64,
        plaintext: plainCopy,
        aad: aadCopy,
      });
      return { ciphertextB64, evictedDevices };
    } finally {
      plainCopy.fill(0);
      aadCopy.fill(0);
    }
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
    try {
      const raw = await options.localOp<number[] | Uint8Array>("mlsExportSecret", {
        groupIdB64,
        label,
        context,
        len: 32,
      });
      return raw instanceof Uint8Array ? raw : Uint8Array.from(raw);
    } finally {
      label.fill(0);
      context.fill(0);
    }
  }

  async function groupSummary(groupId: string) {
    const groupIdB64 = groupIdUuidToB64(groupId);
    return options.localOp<MlsGroupSummary>("mlsGroupSummary", { groupIdB64 });
  }

  async function device() {
    if (!options.currentDevice) throw Error("DEVICE_NOT_AUTHORIZED");
    const { instanceId, userId, deviceId } = await options.currentDevice();
    return { instanceId, userId, deviceId };
  }

  return Object.freeze({
    ...createMailbox({
      control: mls,
      local: options.localOp,
      device,
      encodeGroup: groupIdUuidToB64,
      beforeSend: enforcePreSendPcs,
      // A scoped mailbox read must never reuse an all-groups Welcome reader.
      join: (groups) => drainWelcomes(groups),
      sync: syncCommits,
      create: createGroup,
      add: addMember,
      summary: groupSummary,
    }),
    device,
    control: mls,
    ensureKeyPackages,
    createGroup,
    syncWelcomes,
    syncCommits,
    addMember,
    resumeMembership,
    removeMember,
    selfUpdate,
    enforcePreSendPcs,
    encryptMessage,
    decryptMessage,
    exportSnapshotKey,
    groupSummary,
  });
}
