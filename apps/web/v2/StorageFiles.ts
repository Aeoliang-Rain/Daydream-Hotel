import type { startCloudSession } from "../../../platform/sdk/src/privacy";
import type { Resource } from "../../../platform/sdk/src/program";
import type { PrivateFile } from "./secure-media";
import { previewFile, sealFile } from "./secure-media";

type Store = ReturnType<typeof import("./private-storage").storageBridge>;
type Session = Awaited<ReturnType<typeof startCloudSession>>;
type Frame = { transfer: string; revision: string; size: number; data: string; value: unknown };
type Local = (id: string, op: unknown) => Promise<{ revision: string; value?: unknown }>;
const chunkSize = 524288;
const uuid = (x: unknown): x is string =>
  typeof x === "string" && /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(x);
function encode(buf: ArrayBuffer) {
  const bytes = new Uint8Array(buf);
  let out = "";
  for (let n = 0; n < bytes.length; n += 8192)
    out += String.fromCharCode(...bytes.subarray(n, n + 8192));
  return btoa(out).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}
export type StoragePrompt = { kind: "storage"; resource: Resource; object: string } & (
  | { action: "pick"; choose: (file: File) => void }
  | { action: "upload"; name: string; bytes: number }
  | { action: "preview"; file: PrivateFile }
  | { action: "share"; revision: string; member?: string }
  | { action: "remove"; revision: string }
  | {
      action: "membership";
      revision: string;
      member: string;
      history: "future" | "current" | "history" | "revoke";
      historyWindow?: [number, number];
    }
);
async function localFile(
  store: Store,
  local: Local,
  item: Resource,
  object: string,
  revision: string | undefined,
  source?: File,
) {
  const call = (op: object) => local(item.id, { ...op, object }) as Promise<Frame>;
  const packed = source && (await sealFile(source));
  const descriptor = packed && (await store.seal(item, object, packed.describe(object)));
  const start = await call(
    packed
      ? { kind: "pick", size: packed.body.size, parent: revision ?? null }
      : { kind: "preview", revision },
  );
  const transfer = start.transfer;
  if (!uuid(transfer)) throw Error("LOCAL_STORAGE_UNAVAILABLE");
  try {
    if (packed) {
      for (let offset = 0; offset < packed.body.size; offset += chunkSize) {
        const body = await packed.body.slice(offset, offset + chunkSize).arrayBuffer();
        await call({ kind: "part", transfer, offset, data: encode(body) });
      }
      const result = await call({ kind: "finish", transfer, value: descriptor });
      return { revision: result.revision, file: undefined };
    }
    const value = await store.open(item, object, start.value);
    if (
      typeof value !== "string" ||
      !Number.isSafeInteger(start.size) ||
      start.size < 1 ||
      start.size > 16 * 1024 * 1024
    )
      throw Error("ENCRYPTED_OBJECT_UNREADABLE");
    async function* stream() {
      for (let offset = 0; offset < start.size; offset += chunkSize) {
        const reply = await call({ kind: "part", transfer, offset });
        const bytes = Uint8Array.from(
          atob(reply.data.replaceAll("-", "+").replaceAll("_", "/")),
          (c) => c.charCodeAt(0),
        );
        if (bytes.length !== Math.min(chunkSize, start.size - offset))
          throw Error("ENCRYPTED_OBJECT_UNREADABLE");
        yield bytes;
      }
    }
    const file = await previewFile(stream(), object, value);
    return { revision: start.revision, file };
  } catch (error) {
    await call({ kind: "cancel", transfer }).catch(() => undefined);
    throw error;
  }
}
// The signed resource determines the location. File input, device targets,
// media handles and ciphertext never go to the guest worker.
export async function encryptedAction(
  store: Store,
  local: Local,
  item: Resource,
  op: Record<string, unknown>,
  gesture: boolean,
  session?: Session,
) {
  const { kind, object, revision } = op;
  if (
    !gesture ||
    !item.encrypted ||
    item.access !== "owner" ||
    !uuid(object) ||
    (revision !== undefined && !uuid(revision)) ||
    (item.location === "cloud") !== Boolean(session)
  )
    throw Error("OPERATION_DENIED");
  const cloud = session && store.cloud(session);
  const base = { kind: "storage", resource: item, object } as const;
  const { member, ownerMember, history } = op;
  if (ownerMember !== undefined && (kind !== "preview" || !cloud || !uuid(ownerMember)))
    throw Error("INVALID_OBJECT");
  if (kind === "membership") {
    if (
      !cloud ||
      !revision ||
      !uuid(member) ||
      (history !== "future" &&
        history !== "current" &&
        history !== "history" &&
        history !== "revoke")
    )
      throw Error("INVALID_OBJECT");
    let historyWindow: [number, number] | undefined;
    const range = op.historyWindow;
    if (range !== undefined) {
      if (
        history !== "history" ||
        !Array.isArray(range) ||
        range.length !== 2 ||
        !Number.isSafeInteger(range[0]) ||
        !Number.isSafeInteger(range[1]) ||
        range[0] < 0 ||
        range[0] >= range[1] ||
        range[1] > 253402300800000
      )
        throw Error("INVALID_OBJECT");
      historyWindow = [range[0], range[1]];
    }
    if (!(await store.prompt({ ...base, action: kind, revision, member, history, historyWindow })))
      throw Error("CANCELLED");
    return cloud.manage(item, object, member, history, {
      historyWindow,
      expectedRevision: revision,
    });
  }
  if (kind === "share") {
    if (!cloud || !revision || (member !== undefined && !uuid(member)))
      throw Error("INVALID_OBJECT");
    if (!(await store.prompt({ ...base, action: kind, revision, member })))
      throw Error("CANCELLED");
    return cloud.share(item, object, revision, member);
  }
  if (kind === "remove") {
    if (!revision) throw Error("INVALID_OBJECT");
    if (!(await store.prompt({ ...base, action: kind, revision }))) throw Error("CANCELLED");
    if (!cloud) return local(item.id, { kind: "remove", object, revision });
    return cloud.remove(item, object, revision);
  }
  if (item.kind !== "folder") throw Error("INVALID_OBJECT");
  if (kind === "pick") {
    let selected: File | undefined;
    if (
      !(await store.prompt({
        ...base,
        action: "pick",
        choose: (f) => {
          selected = f;
        },
      })) ||
      !selected
    )
      throw Error("CANCELLED");
    if (cloud) return cloud.put(item, object, selected, revision ?? null);
    return { revision: (await localFile(store, local, item, object, revision, selected)).revision };
  }
  if (kind !== "preview") throw Error("INVALID_OBJECT");
  let file: PrivateFile | undefined;
  try {
    let current: string;
    if (cloud) {
      const result = await cloud.get(item, object, revision, ownerMember);
      current = result.revision;
      file = result.value as PrivateFile;
    } else {
      const result = await localFile(store, local, item, object, revision);
      current = result.revision;
      file = result.file;
    }
    if (!file) throw Error("ENCRYPTED_OBJECT_UNREADABLE");
    if (!(await store.prompt({ ...base, action: "preview", file }))) throw Error("CANCELLED");
    return { revision: current };
  } finally {
    file?.dispose();
  }
}
