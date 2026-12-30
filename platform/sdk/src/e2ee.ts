import { outboxFields as fields, roomId, validOutboxInput } from "./local-business.js";
import { createMlsDelivery } from "./mls-delivery.js";
/** The host keeps the application identity, transport, keys and device directory.
 * All handles are scoped to this launch. Metadata events never contain plaintext. */
export type Access = "read" | "send";
export type Session = {
  ref: string;
  expires: number;
  access: Access;
  /** Delivery hint at open time. Never grants permission to manage or send. */
  managerAvailable?: boolean;
};
export type DeviceState = "unregistered" | "pending" | "trusted" | "revoked";
export type Summary = {
  id: string;
  sequence: string;
  own: boolean;
  attachment?: boolean;
  state: "SEALED" | "RETRACTED" | "SENDER_REVOKED" | "MISSING_KEY";
};
export type SealedCommand =
  | "devices.status"
  | "devices.requestVerification"
  | "sessions.open"
  | "members.self"
  | "members.invite"
  | "members.remove"
  | "sessions.watch"
  | "sessions.close"
  | "messages.send"
  | "messages.list"
  | "messages.read"
  | "messages.pending"
  | "messages.retry"
  | "messages.discard"
  | "messages.retract"
  | "attachments.prepare"
  | "attachments.open"
  | "history.status"
  | "history.requestRecovery"
  | "mlsPublishKeyPackages"
  | "mlsClaimKeyPackage"
  | "mlsCreateGroup"
  | "mlsSubmitCommit"
  | "mlsFetchCommits"
  | "mlsGroupStatus"
  | "mlsFetchWelcomes"
  | "mlsAckWelcome"
  | "mlsPostMessage"
  | "mlsPrepareHistory"
  | "mlsFetchMessages";
export type Completion = { completed: boolean };
export type Change = { active: boolean; changed: boolean };
export type SecureRequest = <T>(command: SealedCommand, data: unknown) => Promise<T>;

export function encryption(bridge: { secure?: SecureRequest }) {
  async function call<T>(command: SealedCommand, data: unknown): Promise<T> {
    if (!bridge.secure) throw Error("E2EE_UNAVAILABLE");
    return bridge.secure<T>(command, data);
  }
  return Object.freeze({
    mls: createMlsClient(call),
    devices: {
      status: () => call<{ state: DeviceState }>("devices.status", {}),
      requestVerification: () => call<Completion>("devices.requestVerification", {}),
    },
    members: {
      self: () => call<{ member: string }>("members.self", {}),
      invite: (ref: string, member: string) => call<Completion>("members.invite", { ref, member }),
      remove: (ref: string, member: string) => call<Completion>("members.remove", { ref, member }),
    },
    sessions: {
      open: async (purpose: string, access: Access) => {
        if (access !== "read" && access !== "send") throw Error("INVALID_SECURE_ACCESS");
        return call<Session>("sessions.open", { purpose, access });
      },
      close: (ref: string) => call<void>("sessions.close", { ref }),
      watch(ref: string, listener: (change: Change) => void) {
        let done = false;
        let handle: ReturnType<typeof setTimeout> | undefined;
        const tick = async () => {
          const change = await call<Change>("sessions.watch", { ref }).catch(() => ({
            active: false,
            changed: false,
          }));
          if (done) return;
          if (change.active) handle = setTimeout(tick, 5000);
          if (!change.active || change.changed) listener(change);
        };
        void tick();
        return () => {
          done = true;
          clearTimeout(handle);
        };
      },
    },
    messages: {
      list: (ref: string, after = "0") => call<Summary[]>("messages.list", { ref, after }),
      send: (ref: string, text: string, id: string = crypto.randomUUID()) =>
        call<{ id: string; sequence: string }>("messages.send", { ref, text, id }),
      /** Only retry identifiers and attachment flags for this device and send session. */
      async pending(ref: string) {
        if (!validOutboxInput("messages.pending", { ref })) throw Error("OPERATION_DENIED");
        const value = await call<unknown>("messages.pending", { ref });
        if (!fields(value, "pending") || !Array.isArray(value.pending) || value.pending.length > 32)
          throw Error("INVALID_OUTPUT");
        const pending: { id: string; attachment: boolean }[] = [];
        const seen = new Set<string>();
        for (const row of value.pending) {
          if (
            !fields(row, "id", "attachment") ||
            !roomId(row.id) ||
            seen.has(row.id) ||
            typeof row.attachment !== "boolean"
          )
            throw Error("INVALID_OUTPUT");
          seen.add(row.id);
          pending.push({ id: row.id, attachment: row.attachment });
        }
        return { pending };
      },
      retry: (ref: string, id: string) =>
        call<{ id: string; sequence: string }>("messages.retry", { ref, id }),
      /** Stops local retries only. This neither acknowledges delivery nor retracts a message. */
      async discard(ref: string, id: string): Promise<Completion> {
        if (!validOutboxInput("messages.discard", { ref, id })) throw Error("OPERATION_DENIED");
        const value = await call<unknown>("messages.discard", { ref, id });
        if (!fields(value, "completed") || typeof value.completed !== "boolean")
          throw Error("INVALID_OUTPUT");
        return { completed: value.completed };
      },
      read: (ref: string, id: string) => call<{ text: string }>("messages.read", { ref, id }),
      retract: (ref: string, id: string) => call<Completion>("messages.retract", { ref, id }),
    },
    attachments: {
      /** A trusted picker asks the traveler for a local file and confirms the recipient roster. */
      prepare: (ref: string) =>
        call<{ id: string; sequence: string } | null>("attachments.prepare", { ref }),
      open: (ref: string, id: string, action: "preview" | "export" = "preview") =>
        call<Completion>("attachments.open", { ref, id, action }),
    },
    history: {
      status: (ref: string, after = "0") =>
        call<{ accessible: number; unavailable: number; next: string | null }>("history.status", {
          ref,
          after,
        }),
      /** Shows recovery prerequisites. This prompt cannot recover keys or history. */
      async requestRecovery(): Promise<{ completed: false }> {
        await call<unknown>("history.requestRecovery", {});
        return { completed: false };
      },
    },
  });
}

export type MlsHistoryMode = "after_join" | "current_snapshot" | "approved_history";

export type MlsMemberIdentity = {
  instanceId: string;
  userId: string;
  deviceId: string;
};

export type MlsKeyPackage = {
  id: string;
  deviceId: string;
  travelerId: string;
  ciphersuite: 1;
  packageB64: string;
  digest: string;
};

export type MlsGroupSummary = {
  groupIdB64: string;
  epoch: number;
  treeHashHex: string;
  members: MlsMemberIdentity[];
};

export type MlsCommitBundle = {
  groupIdB64: string;
  expectedEpoch: number;
  nextEpoch: number;
  commitB64: string;
  welcomeB64: string | null;
  nextTreeHashHex: string;
};

export type MlsAddedDevice = {
  travelerId: string;
  deviceId: string;
  historyMode: MlsHistoryMode;
};

export type MlsSubmit = {
  groupId: string;
  expectedEpoch: number;
  commitB64: string;
  nextTreeHash: string;
  addedDevices?: readonly MlsAddedDevice[];
  removedDevices?: readonly string[];
  welcomeB64?: string | null;
};

export type MlsCommit = {
  epoch: number;
  actorDevice: string;
  commitB64: string;
  treeHash: string;
};

export type MlsCommitPage = {
  commits: MlsCommit[];
  revokedDeviceIds?: string[];
  hasMore?: boolean;
};

export type MlsGroupStatus = {
  groupId: string;
  epoch: number;
  treeHash: string;
  revokedDeviceIds: string[];
};

export type MlsAccepted = {
  epoch: number;
  treeHash: string;
};

export type MlsEpochConflict = {
  error: "MLS_EPOCH_CONFLICT";
  currentEpoch: number;
  missingCommits: MlsCommit[];
};

export type MlsWelcome = {
  id: string;
  groupId: string;
  epoch: number;
  welcomeB64: string;
};

export type MlsPrepared = {
  bundle: MlsCommitBundle;
  addedDevices?: readonly MlsAddedDevice[];
  removedDevices?: readonly string[];
};

/**
 * Implemented by the trusted local host.
 * Each mutation resolves only after durable Worker persistence.
 * A new Add preparation must obtain a fresh KeyPackage on each attempt.
 */
export type MlsCommitDriver = {
  prepare(): Promise<MlsPrepared>;

  confirm(bundle: MlsCommitBundle, accepted: MlsAccepted): Promise<MlsGroupSummary>;

  discard(bundle: MlsCommitBundle): Promise<void>;

  replay(commit: MlsCommit): Promise<MlsGroupSummary | null>;
};

function isEpoch(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isTreeHash(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{64}$/i.test(value);
}

function sameTree(left: string, right: string): boolean {
  return isTreeHash(left) && isTreeHash(right) && left.toLowerCase() === right.toLowerCase();
}

function isCommit(value: unknown): value is MlsCommit {
  if (!value || typeof value !== "object") return false;

  const v = value as Partial<MlsCommit>;

  return (
    isEpoch(v.epoch) &&
    typeof v.actorDevice === "string" &&
    typeof v.commitB64 === "string" &&
    v.commitB64.length > 0 &&
    v.commitB64.length <= 349528 &&
    isTreeHash(v.treeHash)
  );
}

function conflictFrom(value: unknown): MlsEpochConflict | undefined {
  if (!value || typeof value !== "object") return undefined;

  const candidate = value as Partial<MlsEpochConflict>;

  if (
    candidate.error !== "MLS_EPOCH_CONFLICT" ||
    !isEpoch(candidate.currentEpoch) ||
    !Array.isArray(candidate.missingCommits) ||
    candidate.missingCommits.length > 128 ||
    !candidate.missingCommits.every(isCommit)
  )
    return undefined;

  return candidate as MlsEpochConflict;
}

function groupIdB64(groupId: string): string {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(groupId))
    throw Error("INVALID_MLS_GROUP");

  const hex = groupId.replaceAll("-", "");
  let binary = "";

  for (let i = 0; i < hex.length; i += 2) {
    binary += String.fromCharCode(Number.parseInt(hex.slice(i, i + 2), 16));
  }

  return btoa(binary);
}

function validateProposal(groupId: string, proposal: MlsPrepared): MlsSubmit {
  const { bundle: b, addedDevices = [], removedDevices = [] } = proposal;

  if (
    b.groupIdB64 !== groupIdB64(groupId) ||
    !isEpoch(b.expectedEpoch) ||
    !isEpoch(b.nextEpoch) ||
    b.nextEpoch !== b.expectedEpoch + 1 ||
    !isTreeHash(b.nextTreeHashHex) ||
    typeof b.commitB64 !== "string" ||
    !b.commitB64.length ||
    b.commitB64.length > 349528 ||
    addedDevices.length > 1 ||
    removedDevices.length > 256 ||
    new Set(removedDevices).size !== removedDevices.length ||
    (addedDevices.length === 1) !== (b.welcomeB64 != null) ||
    (b.welcomeB64 != null &&
      (typeof b.welcomeB64 !== "string" || !b.welcomeB64.length || b.welcomeB64.length > 349528))
  )
    throw Error("INVALID_MLS_PROPOSAL");

  return {
    groupId,
    expectedEpoch: b.expectedEpoch,
    commitB64: b.commitB64,
    nextTreeHash: b.nextTreeHashHex,
    addedDevices,
    removedDevices,
    welcomeB64: b.welcomeB64,
  };
}

export function createMlsClient(call: SecureRequest) {
  const publishKeyPackages = (packagesB64: readonly string[]) => {
    if (
      packagesB64.length < 1 ||
      packagesB64.length > 32 ||
      packagesB64.some((p) => !p.length || p.length > 87384)
    )
      throw Error("INVALID_MLS_REQUEST");

    return call<{ inserted: number; available: number }>("mlsPublishKeyPackages", { packagesB64 });
  };

  const claimKeyPackage = (targetDevice: string) =>
    call<MlsKeyPackage>("mlsClaimKeyPackage", { targetDevice });

  const createGroup = (groupId: string, treeHash: string) =>
    call<MlsAccepted & { groupId: string }>("mlsCreateGroup", { groupId, treeHash });

  const submitCommit = async (input: MlsSubmit): Promise<MlsAccepted> => {
    const result = await call<MlsAccepted | MlsEpochConflict>("mlsSubmitCommit", input);

    const conflict = conflictFrom(result);
    if (conflict) throw conflict;

    if (!result || !("epoch" in result) || !isEpoch(result.epoch) || !isTreeHash(result.treeHash))
      throw Error("INVALID_MLS_RESPONSE");

    return result;
  };

  const fetchCommitsPage = async (groupId: string, afterEpoch: number): Promise<MlsCommitPage> => {
    if (!isEpoch(afterEpoch)) throw Error("INVALID_MLS_EPOCH");

    const result = await call<{
      commits: MlsCommit[];
      revokedDeviceIds?: unknown;
      hasMore?: unknown;
    }>("mlsFetchCommits", { groupId, afterEpoch });

    if (
      !Array.isArray(result?.commits) ||
      result.commits.length > 128 ||
      !result.commits.every(isCommit)
    )
      throw Error("INVALID_MLS_RESPONSE");

    let revokedDeviceIds: string[] | undefined;
    if (result.revokedDeviceIds !== undefined) {
      if (
        !Array.isArray(result.revokedDeviceIds) ||
        !result.revokedDeviceIds.every((id) => typeof id === "string" && id.length > 0)
      )
        throw Error("INVALID_MLS_RESPONSE");
      revokedDeviceIds = result.revokedDeviceIds;
    }

    let hasMore: boolean | undefined;
    if (result.hasMore !== undefined) {
      if (typeof result.hasMore !== "boolean") throw Error("INVALID_MLS_RESPONSE");
      hasMore = result.hasMore;
    }

    return {
      commits: result.commits,
      ...(revokedDeviceIds !== undefined ? { revokedDeviceIds } : {}),
      ...(hasMore !== undefined ? { hasMore } : {}),
    };
  };

  const fetchCommits = async (groupId: string, afterEpoch: number): Promise<MlsCommit[]> =>
    (await fetchCommitsPage(groupId, afterEpoch)).commits;

  const groupStatus = async (groupId: string): Promise<MlsGroupStatus> => {
    groupIdB64(groupId);
    const result = await call<MlsGroupStatus>("mlsGroupStatus", { groupId });
    if (
      !result ||
      typeof result !== "object" ||
      result.groupId !== groupId ||
      !isEpoch(result.epoch) ||
      !isTreeHash(result.treeHash) ||
      !Array.isArray(result.revokedDeviceIds) ||
      !result.revokedDeviceIds.every((id) => typeof id === "string" && id.length > 0)
    )
      throw Error("INVALID_MLS_RESPONSE");
    return result;
  };

  const fetchWelcomes = async (): Promise<MlsWelcome[]> => {
    const result = await call<{ welcomes: MlsWelcome[] }>("mlsFetchWelcomes", {});

    if (!Array.isArray(result?.welcomes) || result.welcomes.length > 64)
      throw Error("INVALID_MLS_RESPONSE");

    return result.welcomes;
  };

  const ackWelcome = (welcomeId: string) => call<Completion>("mlsAckWelcome", { welcomeId });

  async function commitWithRetry(groupId: string, driver: MlsCommitDriver): Promise<MlsAccepted> {
    const expectedGroup = groupIdB64(groupId);

    async function confirm(bundle: MlsCommitBundle, accepted: MlsAccepted): Promise<MlsAccepted> {
      if (
        accepted.epoch !== bundle.nextEpoch ||
        !sameTree(accepted.treeHash, bundle.nextTreeHashHex)
      )
        throw Error("MLS_ACCEPTANCE_MISMATCH");

      const summary = await driver.confirm(bundle, accepted);

      if (
        summary.groupIdB64 !== expectedGroup ||
        summary.epoch !== accepted.epoch ||
        !sameTree(summary.treeHashHex, accepted.treeHash)
      )
        throw Error("MLS_CONFIRMATION_MISMATCH");

      return accepted;
    }

    for (let attempt = 0; attempt < 5; attempt++) {
      const prepared = await driver.prepare();
      const bundle = prepared.bundle;
      const input = validateProposal(groupId, prepared);

      let accepted: MlsAccepted;

      try {
        accepted = await submitCommit(input);
      } catch (error: unknown) {
        const conflict = conflictFrom(error);

        // A timeout, transport failure, malformed response or permission error
        // cannot establish whether the server accepted the pending Commit.
        if (!conflict || conflict.currentEpoch <= bundle.expectedEpoch) {
          throw error;
        }

        let cursor = bundle.expectedEpoch;
        let page = conflict.missingCommits;
        let discarded = false;

        while (cursor < conflict.currentEpoch) {
          if (!page.length) throw Error("MLS_COMMIT_GAP");

          for (const winning of page) {
            if (cursor === conflict.currentEpoch) break;

            if (!isCommit(winning) || winning.epoch !== cursor + 1) {
              throw Error("MLS_COMMIT_GAP");
            }

            if (!discarded) {
              // A prior submission may have succeeded while its response
              // was lost. Confirm the original pending state in that case.
              if (winning.commitB64 === bundle.commitB64) {
                return confirm(bundle, {
                  epoch: winning.epoch,
                  treeHash: winning.treeHash,
                });
              }

              await driver.discard(bundle);
              discarded = true;
            }

            const summary = await driver.replay(winning);

            if (summary === null) throw Error("MLS_MEMBER_REMOVED");

            if (
              summary.groupIdB64 !== expectedGroup ||
              summary.epoch !== winning.epoch ||
              !sameTree(summary.treeHashHex, winning.treeHash)
            )
              throw Error("MLS_REPLAY_MISMATCH");

            cursor = winning.epoch;
          }

          if (cursor < conflict.currentEpoch) {
            page = await fetchCommits(groupId, cursor);
          }
        }

        // Catch up even after the final unsuccessful attempt.
        if (attempt === 4) throw conflict;

        continue;
      }

      // Confirmation failures must never enter the discard/retry branch.
      return confirm(bundle, accepted);
    }

    throw Error("MLS_RETRY_EXHAUSTED");
  }

  return Object.freeze({
    ...createMlsDelivery(call),
    publishKeyPackages,
    claimKeyPackage,
    createGroup,
    submitCommit,
    fetchCommits,
    fetchCommitsPage,
    groupStatus,
    fetchWelcomes,
    ackWelcome,
    commitWithRetry,
  });
}
