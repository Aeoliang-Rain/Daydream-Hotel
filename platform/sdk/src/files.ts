import type { Bridge } from "./index.js";
export const fileCommands = [
  "fileList",
  "fileRead",
  "fileBegin",
  "filePart",
  "fileCommit",
  "fileAbort",
  "fileDelete",
] as const;
export type FileCommand = (typeof fileCommands)[number];
export interface Attachment {
  id: string;
  name: string;
  bytes: number;
  kind: string;
  checksum: string;
  created: string;
  recordKey: string | null;
}
export interface UploadOptions {
  name: string;
  request: string;
  recordKey?: string;
  signal?: AbortSignal;
  onProgress?: (done: number, total: number) => void;
  /** The trusted uploader may bind one explicit selection to these exact bytes. */
  beforeBegin?: (
    file: Readonly<{
      request: string;
      name: string;
      bytes: number;
      kind: string;
      recordKey?: string | undefined;
      checksum: string;
    }>,
  ) => Promise<void>;
}
const size = 524288;
const sha = async (buf: ArrayBuffer) =>
  Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", buf)), (n) =>
    n.toString(16).padStart(2, "0"),
  ).join("");
const manifest = (hashes: string[]) => sha(new TextEncoder().encode(hashes.join("\n")).buffer);
function encode(buf: ArrayBuffer) {
  const bytes = new Uint8Array(buf);
  let text = "";
  for (let i = 0; i < bytes.length; i += 8192)
    text += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(text);
}
type Reply = { sha256: string; data: string; checksum: string; bytes: number; kind: string };
type Transfer = { id: string; committed: boolean; received: number[] };
async function unpack(reply: Reply) {
  const raw = atob(reply.data);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
  if (bytes.length > size || (await sha(bytes.buffer)) !== reply.sha256)
    throw Error("FILE_CORRUPT");
  return bytes;
}
export function attachments(b: Pick<Bridge, "request">) {
  return {
    list: (after?: string) => b.request<Attachment[]>("fileList", { after }),
    remove: (id: string, request: string = crypto.randomUUID()) =>
      b.request<{ removed: boolean }>("fileDelete", { id, request }),
    abort: (id: string, request: string) =>
      b.request<{ cancelled: boolean }>("fileAbort", { id, request }),
    async upload(source: Blob, options: UploadOptions) {
      const { name, request, recordKey, signal, onProgress } = options;
      if (!source.size || source.size > 1073741824) throw Error("INVALID_FILE");
      const kind = [
        "image/png",
        "image/jpeg",
        "image/webp",
        "application/pdf",
        "text/plain",
        "application/ciphertext",
      ].includes(source.type)
        ? source.type
        : "application/octet-stream";
      const hashes: string[] = [];
      const slice = (part: number) => source.slice(part * size, part * size + size).arrayBuffer();
      for (let part = 0; part * size < source.size; part++) {
        signal?.throwIfAborted();
        hashes.push(await sha(await slice(part)));
      }
      signal?.throwIfAborted();
      const descriptor = Object.freeze({
        request,
        bytes: source.size,
        kind,
        name,
        recordKey,
        checksum: await manifest(hashes),
      });
      signal?.throwIfAborted();
      await options.beforeBegin?.(descriptor);
      signal?.throwIfAborted();
      const first = await b.request<Transfer>("fileBegin", descriptor);
      const id = first.id;
      if (!first.committed) {
        const received = new Set(first.received);
        for (const [part, sha256] of hashes.entries()) {
          signal?.throwIfAborted();
          if (!received.has(part))
            await b.request("filePart", {
              request,
              id,
              part,
              sha256,
              data: encode(await slice(part)),
            });
          onProgress?.(Math.min((part + 1) * size, source.size), source.size);
        }
        signal?.throwIfAborted();
        await b.request("fileCommit", { request, id });
      }
      return id;
    },
    async image(id: string, variant: "thumbnail" | "preview" = "thumbnail") {
      const reply = await b.request<Reply>("fileRead", { id, variant });
      if (reply.kind !== "image/jpeg") throw Error("FILE_CORRUPT");
      return new Blob([await unpack(reply)], { type: "image/jpeg" });
    },
    async *stream(id: string, signal?: AbortSignal) {
      const hashes: string[] = [];
      let total = 0;
      let checksum = "";
      for (let part = 0; ; part++) {
        signal?.throwIfAborted();
        const reply = await b.request<Reply>("fileRead", { id, part });
        if (!part) {
          total = reply.bytes;
          checksum = reply.checksum;
        }
        const bytes = await unpack(reply);
        if (
          !Number.isSafeInteger(total) ||
          total < 1 ||
          total > 1073741824 ||
          reply.checksum !== checksum ||
          reply.bytes !== total ||
          bytes.length !== Math.min(total - part * size, size)
        )
          throw Error("FILE_CORRUPT");
        hashes.push(reply.sha256);
        const end = (part + 1) * size >= total;
        if (end && (await manifest(hashes)) !== checksum) throw Error("FILE_CORRUPT");
        yield bytes;
        if (end) break;
      }
    },
  };
}

// Failed transfers leave the active queue immediately. Retry is always explicit
// and keeps the same operation ID so independent work is never held hostage.
export function transferQueue() {
  const failed = new Map<string, () => Promise<unknown>>();
  const active = new Set<string>();
  let tail = Promise.resolve();
  function schedule<T>(id: string, task: () => Promise<T>) {
    if (active.has(id) || failed.has(id)) return Promise.reject(Error("DUPLICATE_REQUEST"));
    active.add(id);
    const next = tail
      .then(task)
      .catch((e) => {
        failed.set(id, task);
        throw e;
      })
      .finally(() => active.delete(id));
    tail = next.then(
      () => {},
      () => {},
    );
    return next;
  }
  return {
    schedule,
    failed: () => [...failed.keys()],
    forget: (id: string) => failed.delete(id),
    retry(id: string) {
      const fn = failed.get(id);
      if (!fn) return Promise.reject(Error("UNKNOWN_REQUEST"));
      failed.delete(id);
      return schedule(id, fn);
    },
  };
}
