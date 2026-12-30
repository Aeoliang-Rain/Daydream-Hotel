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
}
export interface UploadOptions {
  name: string;
  request: string;
  signal?: AbortSignal;
  onProgress?: (done: number, total: number) => void;
  /** The trusted uploader may bind one explicit selection to these exact bytes. */
  beforeBegin?: (
    file: Readonly<{
      request: string;
      name: string;
      bytes: number;
      kind: string;
      checksum: string;
    }>,
  ) => Promise<void>;
}
const size = 524288;
const UPLOAD_CONCURRENCY = 4;
const STREAM_PREFETCH = 2;
const MAX_CACHED_PARTS = 64; // 32 MiB bounded cache eliminates double Blob read for normal attachments

type NativeBase64Bytes = Uint8Array & { toBase64?: () => string };
type NativeBase64Ctor = typeof Uint8Array & {
  fromBase64?: (value: string) => Uint8Array<ArrayBuffer>;
};

const sha = async (buf: ArrayBuffer | Uint8Array<ArrayBuffer>) =>
  Array.from(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", buf instanceof Uint8Array ? buf : new Uint8Array(buf)),
    ),
    (n) => n.toString(16).padStart(2, "0"),
  ).join("");
const manifest = (hashes: string[]) => sha(new TextEncoder().encode(hashes.join("\n")));
function encode(buf: ArrayBuffer | Uint8Array) {
  const bytes = (buf instanceof Uint8Array ? buf : new Uint8Array(buf)) as NativeBase64Bytes;
  if (typeof bytes.toBase64 === "function") return bytes.toBase64();
  let text = "";
  for (let i = 0; i < bytes.length; i += 8192)
    text += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(text);
}
function decodeBase64(data: string): Uint8Array<ArrayBuffer> {
  const ctor = Uint8Array as NativeBase64Ctor;
  if (typeof ctor.fromBase64 === "function") return ctor.fromBase64(data);
  const raw = atob(data);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
  return bytes;
}
type Reply = { sha256: string; data: string; checksum: string; bytes: number; kind: string };
type Transfer = { id: string; committed: boolean; received: number[] };
async function unpack(reply: Reply): Promise<Uint8Array<ArrayBuffer>> {
  let bytes: Uint8Array<ArrayBuffer>;
  try {
    bytes = decodeBase64(reply.data);
  } catch {
    throw Error("FILE_CORRUPT");
  }
  if (bytes.length > size || (await sha(bytes)) !== reply.sha256) throw Error("FILE_CORRUPT");
  return bytes;
}
// Pass only a transport bound to a declared, authorized folder. A lifecycle
// bridge cannot read, write or enumerate attachments by itself.
export interface FolderTransport {
  request<T>(command: FileCommand, payload: unknown): Promise<T>;
}
export function attachments(b: FolderTransport) {
  return {
    list: (after?: string) => b.request<Attachment[]>("fileList", { after }),
    remove: (id: string, request: string = crypto.randomUUID()) =>
      b.request<{ removed: boolean }>("fileDelete", { id, request }),
    abort: (id: string, request: string) =>
      b.request<{ cancelled: boolean }>("fileAbort", { id, request }),
    async upload(source: Blob, options: UploadOptions) {
      const { name, request, signal, onProgress } = options;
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
      const totalParts = Math.ceil(source.size / size);
      const hashes: string[] = new Array(totalParts);
      const cached: (ArrayBuffer | undefined)[] = new Array(Math.min(totalParts, MAX_CACHED_PARTS));
      const slice = (part: number) => source.slice(part * size, part * size + size).arrayBuffer();
      for (let part = 0; part < totalParts; part++) {
        signal?.throwIfAborted();
        const buf = await slice(part);
        hashes[part] = await sha(buf);
        if (part < cached.length) cached[part] = buf;
      }
      signal?.throwIfAborted();
      const descriptor = Object.freeze({
        request,
        bytes: source.size,
        kind,
        name,
        checksum: await manifest(hashes),
      });
      signal?.throwIfAborted();
      await options.beforeBegin?.(descriptor);
      signal?.throwIfAborted();
      const first = await b.request<Transfer>("fileBegin", descriptor);
      const id = first.id;
      if (!first.committed) {
        const received = new Set(first.received);
        let doneBytes = 0;
        const pending: number[] = [];
        for (let part = 0; part < totalParts; part++) {
          const partSize = Math.min(size, source.size - part * size);
          if (received.has(part)) {
            if (part < cached.length) cached[part] = undefined;
            doneBytes += partSize;
            onProgress?.(doneBytes, source.size);
          } else {
            pending.push(part);
          }
        }
        let cursor = 0;
        let hasFailed = false;
        let failed: unknown;
        const workerCount = Math.min(UPLOAD_CONCURRENCY, pending.length);
        try {
          const workers = Array.from({ length: workerCount }, async () => {
            try {
              while (!hasFailed) {
                signal?.throwIfAborted();
                const index = cursor++;
                const part = pending[index];
                if (part === undefined) return;
                const buf = part < cached.length ? cached[part] : undefined;
                if (part < cached.length) cached[part] = undefined;
                const payload = buf ?? (await slice(part));
                signal?.throwIfAborted();
                if (hasFailed) return;
                await b.request("filePart", {
                  request,
                  id,
                  part,
                  sha256: hashes[part]!,
                  data: encode(payload),
                });
                if (!hasFailed) {
                  doneBytes = Math.min(source.size, doneBytes + payload.byteLength);
                  onProgress?.(doneBytes, source.size);
                }
              }
            } catch (err) {
              if (!hasFailed) {
                hasFailed = true;
                failed = err;
              }
              throw err;
            }
          });
          const settled = await Promise.allSettled(workers);
          for (const outcome of settled) {
            if (outcome.status === "rejected" && !hasFailed) {
              hasFailed = true;
              failed = outcome.reason;
            }
          }
        } finally {
          cached.fill(undefined);
        }
        if (hasFailed) throw failed;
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
      const prefetched = new Map<number, Promise<Reply>>();
      const schedule = (part: number) => {
        if (!prefetched.has(part)) {
          const p = b.request<Reply>("fileRead", { id, part });
          // Prevent unhandled rejections if the consumer aborts or an earlier chunk fails.
          p.catch(() => {});
          prefetched.set(part, p);
        }
      };
      let total = 0;
      let totalParts = 0;
      let checksum = "";
      try {
        for (let part = 0; ; part++) {
          signal?.throwIfAborted();
          const reply = prefetched.has(part)
            ? await prefetched.get(part)!
            : await b.request<Reply>("fileRead", { id, part });
          prefetched.delete(part);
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
          if (!part) totalParts = Math.ceil(total / size);
          hashes.push(reply.sha256);
          const end = (part + 1) * size >= total;
          if (end && (await manifest(hashes)) !== checksum) throw Error("FILE_CORRUPT");
          if (!end && !signal?.aborted) {
            for (let ahead = 1; ahead <= STREAM_PREFETCH && part + ahead < totalParts; ahead++) {
              schedule(part + ahead);
            }
          }
          yield bytes;
          if (end) break;
        }
      } finally {
        prefetched.clear();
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
