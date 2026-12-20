import type { Account } from "../../../platform/sdk/src/client";
import type { RecordContext } from "../../../platform/sdk/src/records";
import { storageHost } from "../../../platform/sdk/src/storage-host";
import { type Current, assertAccount, operation, status } from "./device-host";
import type { Dialogs } from "./secure-host";
import { resized } from "./secure-media";

// Envelopes and device directory remain in the trusted client. ProgramView
// obtains the resource from the signed program, and handles privacy before
// releasing decrypted values. A key operation never creates a new identity.
export function storageBridge(
  account: Account,
  identity: RecordContext,
  source: string,
  ui: Dialogs,
) {
  if (!source) throw Error("UNDECLARED_OPERATION");
  const store = storageHost(account, identity, {
    check: () => assertAccount(account),
    current: (local) =>
      local
        ? operation<Current | null>(account, "status", undefined, { location: "local" })
        : status(account),
    operation: <T>(op: string, generation: string, args: unknown) =>
      operation<T>(account, op, generation, args),
    resized,
  });
  return { ...store, prompt: ui.prompt };
}
