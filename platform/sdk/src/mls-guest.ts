import type { MlsHistoryMode, MlsMemberIdentity } from "./e2ee.js";
import type { Invocation } from "./program.js";

function call(op: string, input: Record<string, unknown>): Invocation {
  return { name: `secure.mls.${op}`, version: 1, input };
}

/** Portable guest request constructors for host-managed RFC 9420 MLS groups.
 * All group keys, TreeKEM secrets, and device identities stay inside the trusted host. */
export const mls = {
  ensureKeyPackages: (force = false) => call("ensureKeyPackages", { force }),
  createGroup: (groupId: string) => call("createGroup", { groupId }),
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
