import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { acceptWebContext, rpc as sessionRpc, signedOut } from "../../../platform/sdk/src/client";
import type {
  MlsCommitBundle,
  MlsGroupSummary,
  SealedCommand,
} from "../../../platform/sdk/src/e2ee";
import type { Program } from "../../../platform/sdk/src/program";
import { endWebSession } from "./connection";
import { disposeDeviceWorker, operation } from "./device-host";
import { createMlsHostHints, createMlsHostSession, groupIdUuidToB64 } from "./mls-host";
import { programSessions } from "./secure-host";

const GROUP_ID = "11111111-1111-4111-8111-111111111111";
const GROUP_B64 = groupIdUuidToB64(GROUP_ID);
const TREE_0 = "aa".repeat(32);
const TREE_1 = "bb".repeat(32);
const TREE_2 = "cc".repeat(32);
const RECEIVER = {
  instanceId: "hotel",
  userId: crypto.randomUUID(),
  deviceId: crypto.randomUUID(),
};

function welcomeFor(groupId: string, epoch = 1) {
  return { groupId, epoch, id: crypto.randomUUID(), welcomeB64: "YQ==" };
}

function joined(groupIdB64: string, epoch: number): MlsGroupSummary {
  return { groupIdB64, epoch, treeHashHex: TREE_1, members: [RECEIVER] };
}

describe("MLS host orchestrator (R11 Manual 03 §2.3-2.4)", () => {
  it("never adopts a group outside the current device scope", async () => {
    const calls: string[] = [];
    const session = createMlsHostSession({
      controlCall: async (command) => {
        calls.push(command);
        throw Error("UNEXPECTED_RPC");
      },
      localOp: async (op, args) => {
        calls.push(op);
        expect(args).toEqual({ groupIdB64: GROUP_B64 });
        throw Error("MLS_ACCESS_DENIED");
      },
      trustedDevices: async () => [],
    });

    await expect(session.groupSummary(GROUP_ID)).rejects.toThrow("MLS_ACCESS_DENIED");
    expect(calls).toEqual(["mlsGroupSummary"]);
  });

  it("isolates invalid welcomes, coalesces readers and resumes after a lost acknowledgement", async () => {
    const good = welcomeFor(GROUP_ID);
    const bad = { ...good, groupId: crypto.randomUUID(), id: crypto.randomUUID() };
    let joins = 0;
    let acknowledgements = 0;
    const session = createMlsHostSession({
      controlCall: async <T>(command: SealedCommand) => {
        if (command === "mlsFetchWelcomes") return { welcomes: [null, bad, good, good] } as T;
        if (command === "mlsFetchCommits") return { commits: [], hasMore: false } as T;
        if (command === "mlsAckWelcome") {
          acknowledgements++;
          if (acknowledgements === 1) throw Error("OFFLINE");
          return { completed: true } as T;
        }
        if (command === "mlsPublishKeyPackages") return { inserted: 16, available: 16 } as T;
        throw Error(command);
      },
      localOp: async <T>(op: string, args: unknown) => {
        if (op === "mlsGenerateKeyPackages")
          return { packages: Array.from({ length: 16 }, () => ({ packageB64: "YQ==" })) } as T;
        if ((args as { groupIdB64: string }).groupIdB64 !== GROUP_B64)
          throw Error("INVALID_RECORD");
        if (op === "mlsJoinFromWelcome") joins++;
        if (!joins) throw Error("MISSING");
        return joined(GROUP_B64, 1) as T;
      },
      currentDevice: async () => RECEIVER,
      trustedDevices: async () => [],
    });
    const first = session.syncWelcomes();
    expect(session.syncWelcomes()).toBe(first);
    expect(await first).toMatchObject({ joined: [], pending: 1, quarantined: 2 });
    expect(await session.syncWelcomes()).toMatchObject({
      joined: [{ groupId: GROUP_ID, epoch: 1 }],
      pending: 0,
      quarantined: 2,
    });
    expect(joins).toBe(1);
    expect(acknowledgements).toBe(2);
  });

  it.each([false, true])(
    "rejoins atomically and retries a lost ACK without replaying the Welcome (managed %s)",
    async (managed) => {
      const welcome = welcomeFor(GROUP_ID, 3);
      const hints = createMlsHostHints();
      hints.available = 16;
      let epoch = 1;
      let failJoin = true;
      let acks = 0;
      const local: string[] = [];
      const session = createMlsHostSession(
        {
          ...(managed ? { managedRoom: GROUP_ID } : {}),
          currentDevice: async () => RECEIVER,
          trustedDevices: async () => [],
          controlCall: async <T>(command: SealedCommand, data: unknown) => {
            if (command === "mlsFetchWelcomes") return { welcomes: [welcome] } as T;
            if (command === "mlsFetchCommits") {
              expect(data).toEqual({ groupId: GROUP_ID, afterEpoch: epoch });
              return { commits: [], hasMore: false } as T;
            }
            if (command === "mlsAckWelcome") {
              expect(data).toEqual({ welcomeId: welcome.id });
              if (++acks === 1) throw Error("OFFLINE");
              return { completed: true } as T;
            }
            throw Error(command);
          },
          localOp: async <T>(op: string, args: unknown) => {
            local.push(op);
            if (op === "mlsGroupSummary") return joined(GROUP_B64, epoch) as T;
            if (op !== "mlsJoinFromWelcome") throw Error(op);
            expect(args).toEqual({
              groupIdB64: GROUP_B64,
              epoch: 3,
              welcomeB64: welcome.welcomeB64,
            });
            if (failJoin) throw Error("INTEGRITY");
            epoch = 3;
            return joined(GROUP_B64, epoch) as T;
          },
        },
        hints,
      );
      if (managed) await expect(session.syncWelcomes()).rejects.toThrow("INTEGRITY");
      else expect(await session.syncWelcomes()).toMatchObject({ joined: [], quarantined: 1 });
      expect([epoch, acks, hints.available]).toEqual([1, 0, 16]);
      failJoin = false;
      if (managed) await expect(session.syncWelcomes()).rejects.toThrow("OFFLINE");
      else expect(await session.syncWelcomes()).toMatchObject({ joined: [], pending: 1 });
      expect([epoch, acks, hints.available]).toEqual([3, 1, 15]);
      // The device already persisted this join and caught up before reconnecting.
      epoch = 4;
      expect(await session.syncWelcomes()).toMatchObject({
        joined: [{ groupId: GROUP_ID, epoch: 4 }],
        pending: 0,
        quarantined: 0,
      });
      expect([acks, hints.available]).toEqual([2, 15]);
      expect(local).toEqual([
        "mlsGroupSummary",
        "mlsJoinFromWelcome",
        "mlsGroupSummary",
        "mlsJoinFromWelcome",
        "mlsGroupSummary",
      ]);
    },
  );

  it("never acknowledges a Welcome using another group, device or join epoch", async () => {
    const welcome = welcomeFor(GROUP_ID, 3);
    const hints = createMlsHostHints();
    hints.available = 16;
    const stored = joined(GROUP_B64, 3);
    const wrong = { ...RECEIVER, deviceId: crypto.randomUUID() };
    const calls: string[] = [];
    for (const result of [
      { ...stored, groupIdB64: groupIdUuidToB64(crypto.randomUUID()) },
      { ...stored, members: [wrong] },
      { ...stored, epoch: 4 },
    ]) {
      const session = createMlsHostSession(
        {
          currentDevice: async () => RECEIVER,
          trustedDevices: async () => [],
          controlCall: async <T>(command: SealedCommand) => {
            calls.push(command);
            if (command === "mlsFetchWelcomes") return { welcomes: [welcome] } as T;
            throw Error(command);
          },
          localOp: async <T>(op: string) => {
            if (op === "mlsGroupSummary") return joined(GROUP_B64, 1) as T;
            if (op === "mlsJoinFromWelcome") return result as T;
            throw Error(op);
          },
        },
        hints,
      );
      expect(await session.syncWelcomes()).toMatchObject({ joined: [], quarantined: 1 });
    }
    expect(calls).toEqual(Array(3).fill("mlsFetchWelcomes"));
  });

  it("does not ACK a persisted join after a device change during catch-up", async () => {
    const hints = createMlsHostHints();
    hints.available = 16;
    let self = RECEIVER;
    const calls: string[] = [];
    const session = createMlsHostSession(
      {
        currentDevice: async () => self,
        trustedDevices: async () => [],
        controlCall: async <T>(command: SealedCommand) => {
          calls.push(command);
          if (command === "mlsFetchWelcomes") return { welcomes: [welcomeFor(GROUP_ID)] } as T;
          if (command === "mlsFetchCommits") {
            self = { ...RECEIVER, deviceId: crypto.randomUUID() };
            return { commits: [], hasMore: false } as T;
          }
          throw Error(command);
        },
        localOp: async <T>(op: string) => {
          if (op !== "mlsGroupSummary") throw Error(op);
          return joined(GROUP_B64, 2) as T;
        },
      },
      hints,
    );
    expect(await session.syncWelcomes()).toMatchObject({ joined: [], quarantined: 1 });
    expect(calls).toEqual(["mlsFetchWelcomes", "mlsFetchCommits"]);
  });

  it("limits mailbox joins to the requested group and its delivered history copies", async () => {
    const direct = welcomeFor(GROUP_ID);
    const unrelated = welcomeFor(crypto.randomUUID());
    const pair = welcomeFor(crypto.randomUUID());
    const packet = {
      id: crypto.randomUUID(),
      groupId: GROUP_ID,
      transportGroup: pair.groupId,
      route: "notes",
      seq: 1,
      epoch: 1,
      sourceId: crypto.randomUUID(),
      targetDeviceId: RECEIVER.deviceId,
      senderId: crypto.randomUUID(),
      senderDevice: crypto.randomUUID(),
      ciphertextB64: "YQ==",
    };
    const hints = createMlsHostHints();
    hints.available = 16;
    const accepted: string[] = [];
    const acks: string[] = [];
    const calls: string[] = [];
    let denied = true;
    const session = createMlsHostSession(
      {
        currentDevice: async () => RECEIVER,
        trustedDevices: async () => [],
        controlCall: async <T>(command: SealedCommand, data: unknown) => {
          calls.push(command);
          if (command === "mlsFetchMessages") {
            if (denied) throw Error("MLS_ACCESS_DENIED");
            return { messages: [packet], hasMore: false } as T;
          }
          if (command === "mlsFetchWelcomes") {
            const welcomes = [unrelated, direct, pair].filter((w) => !acks.includes(w.id));
            return { welcomes } as T;
          }
          if (command === "mlsFetchCommits") return { commits: [], hasMore: false } as T;
          if (command === "mlsAckWelcome") {
            acks.push((data as { welcomeId: string }).welcomeId);
            return { completed: true } as T;
          }
          throw Error(command);
        },
        localOp: async <T>(op: string, args: unknown) => {
          const { groupIdB64 } = args as { groupIdB64: string };
          if (op === "mlsJoinFromWelcome") accepted.push(groupIdB64);
          if (!accepted.includes(groupIdB64)) throw Error("MISSING_KEY");
          if (op === "mlsGroupSummary" || op === "mlsJoinFromWelcome")
            return joined(groupIdB64, 1) as T;
          if (op === "mlsOpenDelivery") throw Error("MISSING_KEY");
          throw Error(op);
        },
      },
      hints,
    );
    await expect(session.fetch(GROUP_ID, "notes")).rejects.toThrow("MLS_ACCESS_DENIED");
    expect(calls).toEqual(["mlsFetchMessages"]);
    denied = false;
    await expect(session.fetch(GROUP_ID, "notes")).resolves.toMatchObject({
      items: [{ id: packet.id, error: "MISSING_KEY" }],
    });
    expect(accepted).toEqual([GROUP_B64, groupIdUuidToB64(pair.groupId)]);
    expect(acks).toEqual([direct.id, pair.id]);
    expect(await session.syncWelcomes()).toMatchObject({
      joined: [{ groupId: unrelated.groupId }],
      pending: 0,
      quarantined: 0,
    });
    expect(acks).toEqual([direct.id, pair.id, unrelated.id]);
  });

  it("auto-replenishes 16 KeyPackages in a single batch call when available drops below 8", async () => {
    const publishedBatches: string[][] = [];
    const localOps: { op: string; args: unknown }[] = [];
    const session = createMlsHostSession({
      controlCall: async <T>(command: SealedCommand, data: unknown) => {
        if (command === "mlsPublishKeyPackages") {
          const pkgs = (data as { packagesB64: string[] }).packagesB64;
          publishedBatches.push(pkgs);
          return { inserted: pkgs.length, available: pkgs.length } as T;
        }
        throw Error(`unexpected ${command}`);
      },
      localOp: async <T>(op: string, args: unknown) => {
        localOps.push({ op, args });
        if (op === "mlsGenerateKeyPackages") {
          const count = (args as { count: number }).count;
          return {
            packages: Array.from({ length: count }, (_, i) => ({
              ciphersuite: 1,
              packageB64: `kp-${i + 1}`,
              digestSha256: "ee".repeat(32),
            })),
          } as T;
        }
        throw Error(`unexpected ${op}`);
      },
      trustedDevices: async () => [],
    });

    const first = await session.ensureKeyPackages();
    expect(first).toEqual({ inserted: 16, available: 16 });
    expect(publishedBatches).toHaveLength(1);
    expect(publishedBatches[0]).toHaveLength(16);
    expect(localOps).toEqual([{ op: "mlsGenerateKeyPackages", args: { count: 16 } }]);

    // Above threshold (>= 8), no duplicate replenishment.
    const second = await session.ensureKeyPackages();
    expect(second).toEqual({ inserted: 0, available: 16 });
    expect(publishedBatches).toHaveLength(1);
  });

  it("shares device hints across business calls without sharing Welcome readers", async () => {
    const hints = createMlsHostHints();
    const readers: string[] = [];
    const session = (ticket: string) =>
      createMlsHostSession(
        {
          trustedDevices: async () => [],
          controlCall: async <T>(command: SealedCommand) => {
            if (command !== "mlsFetchWelcomes") throw Error(command);
            readers.push(ticket);
            return { welcomes: [] } as T;
          },
          localOp: async (op) => {
            throw Error(op);
          },
        },
        hints,
      );
    hints.available = 16;
    const first = session("first");
    const second = session("second");
    const pending = first.syncWelcomes();
    expect(first.syncWelcomes()).toBe(pending);
    await Promise.all([pending, second.syncWelcomes()]);
    expect(readers).toEqual(["first", "second"]);
  });

  it("converges on HTTP 409 MLS_EPOCH_CONFLICT via discard -> replay -> retry", async () => {
    let localEpoch = 0;
    let attempts = 0;
    const ops: string[] = [];

    const session = createMlsHostSession({
      controlCall: async <T>(command: SealedCommand, data: unknown) => {
        if (command === "mlsClaimKeyPackage") {
          return {
            id: "kp-id-1",
            deviceId: "dev-2",
            travelerId: "user-2",
            ciphersuite: 1,
            packageB64: "cGtn",
            digest: "dd".repeat(32),
          } as T;
        }
        if (command === "mlsSubmitCommit") {
          attempts += 1;
          const payload = data as { expectedEpoch: number; nextTreeHash: string };
          if (attempts === 1) {
            const err = Object.assign(Error("MLS_EPOCH_CONFLICT"), {
              error: "MLS_EPOCH_CONFLICT",
              currentEpoch: 1,
              missingCommits: [
                {
                  epoch: 1,
                  actorDevice: "dev-peer",
                  commitB64: "d2lubmluZw==",
                  treeHash: TREE_1,
                },
              ],
            });
            throw err;
          }
          expect(payload.expectedEpoch).toBe(1);
          return { accepted: true, epoch: 2, treeHash: TREE_2 } as T;
        }
        throw Error(`unexpected ${command}`);
      },
      localOp: async <T>(op: string) => {
        ops.push(op);
        if (op === "mlsPrepareAddMember") {
          const bundle: MlsCommitBundle = {
            groupIdB64: GROUP_B64,
            expectedEpoch: localEpoch,
            nextEpoch: localEpoch + 1,
            commitB64: localEpoch === 0 ? "Y29tbWl0MA==" : "Y29tbWl0MQ==",
            welcomeB64: "d2VsY29tZQ==",
            nextTreeHashHex: localEpoch === 0 ? TREE_1 : TREE_2,
          };
          return bundle as T;
        }
        if (op === "mlsDiscardPendingCommit") return undefined as T;
        if (op === "mlsProcessCommit") {
          localEpoch = 1;
          const summary: MlsGroupSummary = {
            groupIdB64: GROUP_B64,
            epoch: 1,
            treeHashHex: TREE_1,
            members: [],
          };
          return summary as T;
        }
        if (op === "mlsConfirmPendingCommit") {
          localEpoch = 2;
          const summary: MlsGroupSummary = {
            groupIdB64: GROUP_B64,
            epoch: 2,
            treeHashHex: TREE_2,
            members: [],
          };
          return summary as T;
        }
        throw Error(`unexpected ${op}`);
      },
      trustedDevices: async () => [],
    });

    const accepted = await session.addMember(GROUP_ID, "dev-2", "after_join");
    expect(accepted).toMatchObject({ epoch: 2, treeHash: TREE_2 });
    expect(attempts).toBe(2);
    expect(ops).toEqual([
      "mlsPrepareAddMember",
      "mlsDiscardPendingCommit",
      "mlsProcessCommit",
      "mlsPrepareAddMember",
      "mlsConfirmPendingCommit",
    ]);
  });

  it("evicts revoked own AND peer member devices from DS mlsGroupStatus BEFORE encrypting and passes zeroed Uint8Arrays", async () => {
    const order: string[] = [];
    const removedTargets: unknown[] = [];
    let capturedPlaintext: Uint8Array | undefined;
    let capturedAad: Uint8Array | undefined;
    let currentEpoch = 0;

    const session = createMlsHostSession({
      controlCall: async <T>(command: SealedCommand) => {
        if (command === "mlsGroupStatus") {
          order.push("groupStatus");
          return {
            groupId: GROUP_ID,
            epoch: currentEpoch,
            treeHash: TREE_0,
            revokedDeviceIds: ["alice-revoked", "bob-revoked"],
          } as T;
        }
        if (command === "mlsSubmitCommit") {
          order.push("submitRemove");
          currentEpoch += 1;
          return {
            accepted: true,
            epoch: currentEpoch,
            treeHash: currentEpoch === 1 ? TREE_1 : TREE_2,
          } as T;
        }
        throw Error(`unexpected ${command}`);
      },
      localOp: async <T>(op: string, args: unknown) => {
        order.push(op);
        if (op === "mlsGroupSummary") {
          const summary: MlsGroupSummary = {
            groupIdB64: GROUP_B64,
            epoch: 0,
            treeHashHex: TREE_0,
            members: [
              { instanceId: "inst-1", userId: "alice", deviceId: "alice-active" },
              { instanceId: "inst-1", userId: "alice", deviceId: "alice-revoked" },
              { instanceId: "inst-1", userId: "bob", deviceId: "bob-revoked" },
            ],
          };
          return summary as T;
        }
        if (op === "mlsPrepareRemoveMember") {
          removedTargets.push((args as { target: unknown }).target);
          const nextEpoch = currentEpoch + 1;
          const bundle: MlsCommitBundle = {
            groupIdB64: GROUP_B64,
            expectedEpoch: currentEpoch,
            nextEpoch,
            commitB64: "cmVtb3Zl",
            welcomeB64: null,
            nextTreeHashHex: nextEpoch === 1 ? TREE_1 : TREE_2,
          };
          return bundle as T;
        }
        if (op === "mlsConfirmPendingCommit") {
          return {
            groupIdB64: GROUP_B64,
            epoch: currentEpoch,
            treeHashHex: currentEpoch === 1 ? TREE_1 : TREE_2,
            members: [{ instanceId: "inst-1", userId: "alice", deviceId: "alice-active" }],
          } as T;
        }
        if (op === "mlsEncryptApplication") {
          const a = args as { plaintext: unknown; aad: unknown };
          expect(a.plaintext).toBeInstanceOf(Uint8Array);
          expect(a.aad).toBeInstanceOf(Uint8Array);
          capturedPlaintext = a.plaintext as Uint8Array;
          capturedAad = a.aad as Uint8Array;
          expect(new TextDecoder().decode(capturedPlaintext)).toBe("secret");
          expect(new TextDecoder().decode(capturedAad)).toBe("meta");
          return "Y2lwaGVydGV4dA==" as T;
        }
        throw Error(`unexpected ${op}`);
      },
      trustedDevices: async () => [
        {
          state: "trusted",
          device: {
            instanceId: "inst-1",
            userId: "alice",
            deviceId: "alice-active",
            identitySignPubKeyBase64: "s",
            identityDhPubKeyBase64: "d",
            revokedAt: null,
          },
        },
      ],
    });

    const result = await session.encryptMessage(
      GROUP_ID,
      new TextEncoder().encode("secret"),
      new TextEncoder().encode("meta"),
    );
    expect(result).toEqual({
      ciphertextB64: "Y2lwaGVydGV4dA==",
      evictedDevices: ["alice-revoked", "bob-revoked"],
    });
    expect(removedTargets).toEqual([
      { instanceId: "inst-1", userId: "alice", deviceId: "alice-revoked" },
      { instanceId: "inst-1", userId: "bob", deviceId: "bob-revoked" },
    ]);
    // Both plaintext and AAD buffers passed to localOp must be wiped in finally.
    expect(capturedPlaintext && Array.from(capturedPlaintext).every((b) => b === 0)).toBe(true);
    expect(capturedAad && Array.from(capturedAad).every((b) => b === 0)).toBe(true);
    expect(order).toEqual([
      "mlsGroupSummary",
      "groupStatus",
      "mlsPrepareRemoveMember",
      "submitRemove",
      "mlsConfirmPendingCommit",
      "mlsPrepareRemoveMember",
      "submitRemove",
      "mlsConfirmPendingCommit",
      "mlsEncryptApplication",
    ]);
  });

  it("paginates byte-budgeted mlsFetchCommits beyond <128 page sizes until hasMore === false", async () => {
    const pagesFetched: number[] = [];
    const session = createMlsHostSession({
      controlCall: async <T>(command: SealedCommand, data: unknown) => {
        if (command === "mlsFetchCommits") {
          const afterEpoch = (data as { afterEpoch: number }).afterEpoch;
          pagesFetched.push(afterEpoch);
          if (afterEpoch === 0) {
            return {
              commits: [{ epoch: 1, actorDevice: "dev-2", commitB64: "YzE=", treeHash: TREE_1 }],
              hasMore: true,
              revokedDeviceIds: ["dev-old"],
            } as T;
          }
          return {
            commits: [{ epoch: 2, actorDevice: "dev-2", commitB64: "YzI=", treeHash: TREE_2 }],
            hasMore: false,
            revokedDeviceIds: [],
          } as T;
        }
        throw Error(`unexpected ${command}`);
      },
      localOp: async <T>(op: string, args: unknown) => {
        if (op === "mlsProcessCommit") {
          const hash = (args as { treeHash: string }).treeHash;
          return {
            groupIdB64: GROUP_B64,
            epoch: hash === TREE_1 ? 1 : 2,
            treeHashHex: hash,
            members: [],
          } as T;
        }
        throw Error(`unexpected ${op}`);
      },
      trustedDevices: async () => [],
    });

    const synced = await session.syncCommits(GROUP_ID, 0);
    expect(pagesFetched).toEqual([0, 1]);
    expect(synced.applied).toBe(2);
    expect(synced.epoch).toBe(2);
  });

  it("SEC-06: syncs stale epoch before PCS eviction when mlsGroupStatus reports newer epoch with revoked peer", async () => {
    const order: string[] = [];
    const removedTargets: unknown[] = [];
    let localEpoch = 0;

    const session = createMlsHostSession({
      controlCall: async <T>(command: SealedCommand, data: unknown) => {
        if (command === "mlsGroupStatus") {
          order.push("groupStatus");
          return {
            groupId: GROUP_ID,
            epoch: 1,
            treeHash: TREE_1,
            revokedDeviceIds: ["carol-revoked"],
          } as T;
        }
        if (command === "mlsFetchCommits") {
          order.push("fetchCommits");
          expect((data as { afterEpoch: number }).afterEpoch).toBe(0);
          return {
            commits: [{ epoch: 1, actorDevice: "bob-active", commitB64: "YWRk", treeHash: TREE_1 }],
            hasMore: false,
            revokedDeviceIds: ["carol-revoked"],
          } as T;
        }
        if (command === "mlsSubmitCommit") {
          order.push("submitRemove");
          expect((data as { expectedEpoch: number }).expectedEpoch).toBe(1);
          return { accepted: true, epoch: 2, treeHash: TREE_2 } as T;
        }
        throw Error(`unexpected ${command}`);
      },
      localOp: async <T>(op: string, args: unknown) => {
        order.push(op);
        if (op === "mlsGroupSummary") {
          return {
            groupIdB64: GROUP_B64,
            epoch: localEpoch,
            treeHashHex: localEpoch === 0 ? TREE_0 : TREE_1,
            members:
              localEpoch === 0
                ? [{ instanceId: "inst-1", userId: "alice", deviceId: "alice-active" }]
                : [
                    { instanceId: "inst-1", userId: "alice", deviceId: "alice-active" },
                    { instanceId: "inst-1", userId: "carol", deviceId: "carol-revoked" },
                  ],
          } as T;
        }
        if (op === "mlsProcessCommit") {
          localEpoch = 1;
          return {
            groupIdB64: GROUP_B64,
            epoch: 1,
            treeHashHex: TREE_1,
            members: [
              { instanceId: "inst-1", userId: "alice", deviceId: "alice-active" },
              { instanceId: "inst-1", userId: "carol", deviceId: "carol-revoked" },
            ],
          } as T;
        }
        if (op === "mlsPrepareRemoveMember") {
          removedTargets.push((args as { target: unknown }).target);
          return {
            groupIdB64: GROUP_B64,
            expectedEpoch: 1,
            nextEpoch: 2,
            commitB64: "cmVtb3Zl",
            welcomeB64: null,
            nextTreeHashHex: TREE_2,
          } as T;
        }
        if (op === "mlsConfirmPendingCommit") {
          localEpoch = 2;
          return {
            groupIdB64: GROUP_B64,
            epoch: 2,
            treeHashHex: TREE_2,
            members: [{ instanceId: "inst-1", userId: "alice", deviceId: "alice-active" }],
          } as T;
        }
        if (op === "mlsEncryptApplication") {
          expect(localEpoch).toBe(2);
          return "Y2lwaGVydGV4dDI=" as T;
        }
        throw Error(`unexpected ${op}`);
      },
      trustedDevices: async () => [
        {
          state: "trusted",
          device: {
            instanceId: "inst-1",
            userId: "alice",
            deviceId: "alice-active",
            identitySignPubKeyBase64: "s",
            identityDhPubKeyBase64: "d",
            revokedAt: null,
          },
        },
      ],
    });

    const result = await session.encryptMessage(GROUP_ID, new TextEncoder().encode("fresh"));
    expect(result).toEqual({
      ciphertextB64: "Y2lwaGVydGV4dDI=",
      evictedDevices: ["carol-revoked"],
    });
    expect(removedTargets).toEqual([
      { instanceId: "inst-1", userId: "carol", deviceId: "carol-revoked" },
    ]);
    expect(order).toEqual([
      "mlsGroupSummary",
      "groupStatus",
      "fetchCommits",
      "mlsProcessCommit",
      "mlsPrepareRemoveMember",
      "submitRemove",
      "mlsConfirmPendingCommit",
      "mlsEncryptApplication",
    ]);
  });

  it("exports 32-byte ddh-snapshot secret using Uint8Arrays bound to groupId and big-endian epoch", async () => {
    let seenLabel: Uint8Array | undefined;
    let seenContext: Uint8Array | undefined;
    let labelCopy: Uint8Array | undefined;
    let contextCopy: Uint8Array | undefined;
    const localSpy = vi.fn(async (_op: string, args: unknown) => {
      const a = args as { label: Uint8Array; context: Uint8Array; groupIdB64: string; len: number };
      expect(a.groupIdB64).toBe(GROUP_B64);
      expect(a.len).toBe(32);
      expect(Array.isArray(a.label)).toBe(false);
      expect(Object.prototype.toString.call(a.label)).toBe("[object Uint8Array]");
      expect(Array.isArray(a.context)).toBe(false);
      expect(Object.prototype.toString.call(a.context)).toBe("[object Uint8Array]");
      seenLabel = a.label;
      seenContext = a.context;
      labelCopy = new Uint8Array(a.label);
      contextCopy = new Uint8Array(a.context);
      return new Uint8Array(32).fill(7);
    });
    const session = createMlsHostSession({
      controlCall: async () => {
        throw Error("no server call expected");
      },
      localOp: async <T>(op: string, args: unknown) => (await localSpy(op, args)) as T,
      trustedDevices: async () => [],
    });

    const key = await session.exportSnapshotKey(GROUP_ID, 5);
    expect(key).toHaveLength(32);
    expect(new TextDecoder().decode(labelCopy)).toBe("ddh-snapshot");
    expect(Array.from(contextCopy ?? [])).toEqual([0, 0, 0, 0, 0, 0, 0, 5]);
    // Both buffers are scrubbed in finally.
    expect(seenLabel && Array.from(seenLabel).every((b) => b === 0)).toBe(true);
    expect(seenContext && Array.from(seenContext).every((b) => b === 0)).toBe(true);
  });
});

describe("SEC-28, SEC-06 & REQ-09: programSessions boundary isolation & exportSnapshotKey gating", () => {
  const account = {
    id: "22222222-2222-4222-8222-222222222222",
    name: "Alice",
    revision: 1,
    favorites: [],
    instance: "11111111-1111-4111-8111-111111111111",
    product: "traveler" as const,
    version: "0.3.2",
    channel: "stable",
    context: "mls-module-gating",
  };
  beforeEach(() => acceptWebContext(account.context));
  afterEach(() => signedOut());
  const identity = {
    dream: "33333333-3333-4333-8333-333333333333",
    digest: "a".repeat(64),
    version: "0.1.0",
    epoch: 1,
    hostSdkVersion: "0.6.0",
    dreamCall: crypto.randomUUID(),
  };
  const program: Program = {
    format: "daydream.dream/1",
    protocolVersion: 5,
    manifestVersion: 1,
    sdk: 5,
    sdkVersion: "0.6.0",
    version: "0.1.0",
    layers: {
      main: {
        role: "frontend",
        version: "0.1.0",
        kind: "js",
        interface: 1,
        requires: { modA: 1, modB: 1 },
        sha256: "a".repeat(64),
      },
      modA: {
        role: "local",
        version: "0.1.0",
        kind: "js",
        interface: 1,
        requires: {},
        secure: ["send"],
        sha256: "b".repeat(64),
      },
      modB: {
        role: "local",
        version: "0.1.0",
        kind: "js",
        interface: 1,
        requires: {},
        secure: [],
        sha256: "c".repeat(64),
      },
    },
    actions: [],
    resources: [],
    requirements: {
      platforms: ["web"],
      devices: ["desktop"],
      windows: ["fullscreen"],
      orientation: ["landscape"],
      inputAny: ["pointer"],
      minWidth: 320,
      minHeight: 320,
      preferredWidth: 720,
      preferredHeight: 600,
      required: [],
      optional: [],
      memoryMiB: 16,
    },
  };
  const ui = { prompt: async () => null, dismiss: () => {} };

  it("denies secure.* calls when moduleId points to modB (secure: []) even if sibling modA has secure flags", async () => {
    const sessB = programSessions(account, identity, program, "main", ui, "modB");
    expect(
      await sessB.invoke({ name: "secure.mls.summary", version: 1, input: { groupId: GROUP_ID } }),
    ).toEqual({ error: "ROOM_ACCESS_DENIED" });
    expect(
      await sessB.invoke({
        name: "secure.mls.exportSnapshotKey",
        version: 1,
        input: { groupId: GROUP_ID, epoch: 1 },
      }),
    ).toEqual({ error: "ROOM_ACCESS_DENIED" });
    sessB.dispose();
  });

  it("SEC-06: requires members flag on mlsClaimKeyPackage", async () => {
    const sessA = programSessions(account, identity, program, "main", ui, "modA");
    // modA has ["send"] only (no "members") -> mlsClaimKeyPackage must be denied
    expect(
      await sessA.invoke({
        name: "secure.mlsClaimKeyPackage",
        version: 1,
        input: { targetDevice: "44444444-4444-4444-8444-444444444444" },
      }),
    ).toEqual({ error: "ROOM_ACCESS_DENIED" });
    // Invalid negative epoch on exportSnapshotKey must be denied
    expect(
      await sessA.invoke({
        name: "secure.mls.exportSnapshotKey",
        version: 1,
        input: { groupId: GROUP_ID, epoch: -1 },
      }),
    ).toEqual({ error: "ROOM_ACCESS_DENIED" });
    sessA.dispose();
  });
});

describe("PERF-05: Web device-host Worker reuse, multiplexing & context teardown", () => {
  const originalWorker = globalThis.Worker;
  const originalSecure = window.isSecureContext;

  afterEach(() => {
    disposeDeviceWorker();
    signedOut();
    vi.unstubAllGlobals();
    globalThis.Worker = originalWorker;
    Object.defineProperty(window, "isSecureContext", {
      value: originalSecure,
      configurable: true,
    });
  });

  it("reuses one Worker per context across multiple ops and terminates immediately on clear/error", async () => {
    const spawned: MockWorker[] = [];
    class MockWorker {
      onmessage: ((e: { data: unknown }) => void) | null = null;
      onerror: (() => void) | null = null;
      onmessageerror: (() => void) | null = null;
      terminated = false;
      messages: unknown[] = [];
      constructor() {
        spawned.push(this);
      }
      postMessage(msg: { id: number; op: string }) {
        this.messages.push(msg);
        if (msg.op === "pending") return;
        queueMicrotask(() => {
          if (this.terminated) return;
          if (msg.op === "boom") {
            this.onerror?.();
            return;
          }
          this.onmessage?.({ data: { id: msg.id, ok: true, value: { op: msg.op, id: msg.id } } });
        });
      }
      terminate() {
        this.terminated = true;
      }
    }

    Object.defineProperty(window, "isSecureContext", { value: true, configurable: true });
    globalThis.Worker = MockWorker as unknown as typeof Worker;
    let generation = "web-session-A";
    vi.stubGlobal("fetch", async () => new Response(JSON.stringify({ context: generation })));
    await sessionRpc("me");

    const acc = {
      context: generation,
      id: "22222222-2222-4222-8222-222222222222",
      name: "Alice",
      revision: 1,
      favorites: [],
      instance: "11111111-1111-4111-8111-111111111111",
      product: "traveler" as const,
      version: "0.3.2",
      channel: "stable",
    };

    const device = { deviceId: crypto.randomUUID(), dream: crypto.randomUUID() };
    const business = {
      dream: device.dream,
      source: "local",
      digest: "a".repeat(64),
      version: "0.1.0",
      hostSdkVersion: "0.6.0",
      sdk: 5,
      protocolVersion: 5,
      manifestVersion: 1,
      epoch: 1,
      dreamCall: crypto.randomUUID(),
    };
    const second = { ...business, dreamCall: crypto.randomUUID() };
    const [r1, r2] = await Promise.all([
      operation<{ op: string; id: number }>(
        acc,
        "mlsGroupSummary",
        "gen-1",
        { ...device, groupIdB64: GROUP_B64 },
        [],
        business,
      ),
      operation<{ op: string; id: number }>(
        acc,
        "mlsGenerateKeyPackages",
        "gen-1",
        { ...device, count: 16 },
        [],
        second,
      ),
    ]);
    expect(spawned).toHaveLength(1);
    expect(spawned[0]?.messages).toMatchObject([
      { op: r1.op, business: { ...business, device: device.deviceId } },
      { op: r2.op, business: { ...second, device: device.deviceId } },
    ]);
    expect(r1.id).not.toBe(r2.id);
    expect(spawned[0]?.terminated).toBe(false);

    // clear immediately terminates the cached worker
    await operation(acc, "clear", "gen-1");
    expect(spawned[0]?.terminated).toBe(true);

    // Next op spawns a fresh worker, and worker error terminates it
    await expect(operation(acc, "boom", "gen-1")).rejects.toThrow("DEVICE_UNAVAILABLE");
    expect(spawned).toHaveLength(2);
    expect(spawned[1]?.terminated).toBe(true);

    const pending = operation(acc, "pending");
    endWebSession(acc.context);
    await expect(pending).rejects.toThrow("DEVICE_CHANGED");
    expect(spawned[2]?.terminated).toBe(true);
    expect(() => operation(acc, "status")).toThrow("DEVICE_CHANGED");
    generation = "web-session-B";
    await sessionRpc("me");
    const next = { ...acc, context: generation };
    await operation(next, "status");
    endWebSession(acc.context);
    expect(() => operation(acc, "status")).toThrow("DEVICE_CHANGED");
    expect(spawned[3]?.terminated).toBe(false);
    window.dispatchEvent(new Event("pagehide"));
    expect(spawned[3]?.terminated).toBe(true);
    await operation(next, "status");
    expect(spawned).toHaveLength(5);
    expect(spawned[4]?.messages[0]).toMatchObject({ temporary: true, context: generation });
    const durable = {
      ...next,
      loginChoices: {
        device: false,
        cloudPrivacy: false,
        localPrivacy: false,
        retention: {
          rememberAccount: true,
          retainLocalData: false,
          keepLoggedIn: false,
          autoLogin: false,
          backgroundOnline: false,
          retainDeviceKeys: true,
        },
      },
    };
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      await operation(next, "status");
      vi.advanceTimersByTime(60_000);
      expect(spawned[4]?.terminated).toBe(false);
      await operation(durable, "status");
      expect(spawned[4]?.terminated).toBe(true);
      expect(spawned[5]?.messages[0]).toMatchObject({ temporary: false });
      vi.advanceTimersByTime(60_000);
      expect(spawned[5]?.terminated).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });
});
