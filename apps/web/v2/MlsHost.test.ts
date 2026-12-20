import { describe, expect, it, vi } from "vitest";
import type {
  MlsCommitBundle,
  MlsGroupSummary,
  SealedCommand,
} from "../../../platform/sdk/src/e2ee";
import { createMlsHostSession, groupIdUuidToB64 } from "./mls-host";

const GROUP_ID = "11111111-1111-4111-8111-111111111111";
const GROUP_B64 = groupIdUuidToB64(GROUP_ID);
const TREE_0 = "aa".repeat(32);
const TREE_1 = "bb".repeat(32);
const TREE_2 = "cc".repeat(32);

describe("MLS host orchestrator (R11 Manual 03 §2.3-2.4)", () => {
  it("auto-replenishes 16 KeyPackages when available drops below 8", async () => {
    let kpSeq = 0;
    const publishedBatches: string[][] = [];
    const session = createMlsHostSession({
      controlCall: async <T>(command: SealedCommand, data: unknown) => {
        if (command === "mlsPublishKeyPackages") {
          const pkgs = (data as { packagesB64: string[] }).packagesB64;
          publishedBatches.push(pkgs);
          return { inserted: pkgs.length, available: pkgs.length } as T;
        }
        throw Error(`unexpected ${command}`);
      },
      localOp: async <T>(op: string) => {
        if (op === "mlsGenerateKeyPackage") {
          kpSeq += 1;
          return { packageB64: `kp-${kpSeq}` } as T;
        }
        throw Error(`unexpected ${op}`);
      },
      trustedDevices: async () => [],
    });

    const first = await session.ensureKeyPackages();
    expect(first).toEqual({ inserted: 16, available: 16 });
    expect(publishedBatches).toHaveLength(1);
    expect(publishedBatches[0]).toHaveLength(16);

    // Above threshold (>= 8), no duplicate replenishment.
    const second = await session.ensureKeyPackages();
    expect(second).toEqual({ inserted: 0, available: 16 });
    expect(publishedBatches).toHaveLength(1);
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

  it("evicts revoked member devices via PCS remove commit BEFORE encrypting application data", async () => {
    const order: string[] = [];
    const removedTargets: unknown[] = [];

    const session = createMlsHostSession({
      controlCall: async <T>(command: SealedCommand) => {
        if (command === "mlsSubmitCommit") {
          order.push("submitRemove");
          return { accepted: true, epoch: 1, treeHash: TREE_1 } as T;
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
              { instanceId: "inst-1", userId: "user-1", deviceId: "dev-active" },
              { instanceId: "inst-1", userId: "user-1", deviceId: "dev-revoked" },
            ],
          };
          return summary as T;
        }
        if (op === "mlsPrepareRemoveMember") {
          removedTargets.push((args as { target: unknown }).target);
          const bundle: MlsCommitBundle = {
            groupIdB64: GROUP_B64,
            expectedEpoch: 0,
            nextEpoch: 1,
            commitB64: "cmVtb3Zl",
            welcomeB64: null,
            nextTreeHashHex: TREE_1,
          };
          return bundle as T;
        }
        if (op === "mlsConfirmPendingCommit") {
          return {
            groupIdB64: GROUP_B64,
            epoch: 1,
            treeHashHex: TREE_1,
            members: [{ instanceId: "inst-1", userId: "user-1", deviceId: "dev-active" }],
          } as T;
        }
        if (op === "mlsEncryptApplication") {
          return "Y2lwaGVydGV4dA==" as T;
        }
        throw Error(`unexpected ${op}`);
      },
      trustedDevices: async () => [
        {
          state: "trusted",
          device: {
            instanceId: "inst-1",
            userId: "user-1",
            deviceId: "dev-active",
            identitySignPubKeyBase64: "s",
            identityDhPubKeyBase64: "d",
            revokedAt: null,
          },
        },
      ],
    });

    const result = await session.encryptMessage(GROUP_ID, new TextEncoder().encode("secret"));
    expect(result).toEqual({ ciphertextB64: "Y2lwaGVydGV4dA==", evictedDevices: ["dev-revoked"] });
    expect(removedTargets).toEqual([
      { instanceId: "inst-1", userId: "user-1", deviceId: "dev-revoked" },
    ]);
    expect(order).toEqual([
      "mlsGroupSummary",
      "mlsPrepareRemoveMember",
      "submitRemove",
      "mlsConfirmPendingCommit",
      "mlsEncryptApplication",
    ]);
  });

  it("exports 32-byte ddh-snapshot secret bound to groupId and big-endian epoch", async () => {
    const localSpy = vi.fn(async (_op: string, _args: unknown) => new Uint8Array(32).fill(7));
    const session = createMlsHostSession({
      controlCall: async () => {
        throw Error("no server call expected");
      },
      localOp: async <T>(op: string, args: unknown) => (await localSpy(op, args)) as T,
      trustedDevices: async () => [],
    });

    const key = await session.exportSnapshotKey(GROUP_ID, 5);
    expect(key).toHaveLength(32);
    expect(localSpy).toHaveBeenCalledWith("mlsExportSecret", {
      groupIdB64: GROUP_B64,
      label: Array.from(new TextEncoder().encode("ddh-snapshot")),
      context: [0, 0, 0, 0, 0, 0, 0, 5],
      len: 32,
    });
  });
});
