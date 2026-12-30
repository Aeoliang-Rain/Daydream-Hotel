import type { MlsHistoryMode, MlsMemberIdentity } from "./e2ee.js";
import type { Invocation } from "./program.js";

function call(op: string, input: Record<string, unknown>): Invocation {
  return { name: `secure.mls.${op}`, version: 1, input };
}

/** Constructors for the dream's local business layer. Only approved display
 * fields return to the frontend. MLS identity and secrets stay on the device. */
export const mls = {
  ensureKeyPackages: (force = false) => call("ensureKeyPackages", { force }),
  device: () => call("device", {}),
  createGroup: (groupId?: string) => call("createGroup", groupId ? { groupId } : {}),
  post: (groupId: string, route: string, text: string) => call("post", { groupId, route, text }),
  fetch: (groupId: string, route: string, after = 0) => call("fetch", { groupId, route, after }),
  shareHistory: (groupId: string, route: string, sourceId: string, targetDeviceId: string) =>
    call("shareHistory", { groupId, route, sourceId, targetDeviceId }),
  syncWelcomes: () => call("syncWelcomes", {}),
  syncCommits: (groupId: string, afterEpoch?: number) =>
    call("syncCommits", afterEpoch === undefined ? { groupId } : { groupId, afterEpoch }),
  addMember: (groupId: string, targetDevice: string, historyMode: MlsHistoryMode = "after_join") =>
    call("addMember", { groupId, targetDevice, historyMode }),
  removeMember: (groupId: string, target: MlsMemberIdentity) =>
    call("removeMember", { groupId, target }),
  selfUpdate: (groupId: string) => call("selfUpdate", { groupId }),
  encrypt: (groupId: string, text: string, aad?: string) =>
    call("encrypt", aad === undefined ? { groupId, text } : { groupId, text, aad }),
  decrypt: (groupId: string, ciphertextB64: string) => call("decrypt", { groupId, ciphertextB64 }),
  summary: (groupId: string) => call("summary", { groupId }),
  exportSnapshotKey: (groupId: string, epoch: number) =>
    call("exportSnapshotKey", { groupId, epoch }),
};
