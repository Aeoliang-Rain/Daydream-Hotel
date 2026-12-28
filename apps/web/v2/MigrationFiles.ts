import type { DataTask, studioData } from "../../../platform/sdk/src/migration";

export const maxPackage = 32 * 1024 * 1024;
const chunkBytes = 256 * 1024;
type Service = ReturnType<typeof studioData>;
type Bytes = Uint8Array<ArrayBuffer>;
export function demand(value: unknown, code = "INVALID_DATA_PACKAGE"): asserts value {
  if (!value) throw Error(code);
}
function base64(input: Bytes) {
  let value = "";
  for (let i = 0; i < input.length; i += 16384)
    value += String.fromCharCode(...input.subarray(i, i + 16384));
  return btoa(value);
}
export function newSecret() {
  return base64(crypto.getRandomValues(new Uint8Array(32)))
    .replaceAll("/", "_")
    .replaceAll("+", "-")
    .replace(/=+$/, "");
}
export async function fingerprint(input: Bytes) {
  const digest = await crypto.subtle.digest("SHA-256", input);
  return Array.from(new Uint8Array(digest), (n) => n.toString(16).padStart(2, "0")).join("");
}
const decoder = new TextDecoder("utf-8", { fatal: true });
const encoder = new TextEncoder();
const idPattern = /^(?!\.{1,2}$)[a-zA-Z0-9._-]{1,100}$/;
const allowedName = (name: string) =>
  !/(密码|口令|令牌|角色|权限|私钥|密钥|token|password|passwd|cookie|privatekey|role|permission|credential|secret|apikey|proxy|authorization|accesskey|authkey|sessionid|prototype|constructor|^proto$)/i.test(
    name.replaceAll("_", ""),
  );
export const fieldName = (name: string) => /^[a-zA-Z0-9_]{1,64}$/.test(name) && allowedName(name);
export const validSource = (name: string) =>
  name.trim() === name &&
  [...name].length <= 80 &&
  encoder.encode(name).length <= 240 &&
  !!name &&
  !/[\p{Cc}\p{Cf}@/:\\]/u.test(name);
const encrypted = (bytes: Bytes) => String.fromCharCode(...bytes.subarray(0, 8)) === "DDHDATA1";
function parseCsv(raw: string) {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  let closed = false;
  const add = () => {
    demand(row.length < 65);
    row.push(field);
    field = "";
    closed = false;
  };
  const finish = () => {
    add();
    if (row.length > 1 || row[0]) rows.push(row);
    demand(rows.length <= 5001);
    row = [];
  };
  for (let index = 0; index < raw.length; index++) {
    const c = raw[index];
    if (quoted) {
      if (c === '"') {
        if (raw[index + 1] === '"') {
          field += '"';
          index++;
        } else {
          quoted = false;
          closed = true;
        }
      } else field += c;
    } else if (c === ",") add();
    else if (c === "\n" || c === "\r") {
      finish();
      if (c === "\r" && raw[index + 1] === "\n") index++;
    } else if (c === '"' && !field && !closed) quoted = true;
    else {
      demand(!closed && c !== '"');
      field += c;
    }
    demand(field.length <= 16384);
  }
  demand(!quoted);
  finish();
  return rows;
}
export type Mapping = { key: string; rename: Record<string, string> };
type Entry = { id: string; data: Record<string, unknown>; files?: string[]; member?: string };
type Attachment = {
  id: string;
  name: string;
  kind: string;
  bytes: number;
  sha256: string;
  content: string;
};
type Source = {
  format: "daydream.source/1";
  schema: number;
  records: Entry[];
  files: Attachment[];
};
export type Prepared = {
  bytes: Bytes;
  sha256: string;
  encrypted: boolean;
  records?: number;
  attachments?: number;
  existing?: number;
  members?: number;
  schema?: number;
};
function checked(value: unknown, fields: string[]) {
  demand(
    !!value &&
      typeof value === "object" &&
      !Array.isArray(value) &&
      Object.keys(value).every((key) => fields.includes(key)),
  );
}
function validRecord(row: Entry) {
  checked(row, ["id", "data", "files", "member"]);
  demand(typeof row.id === "string" && idPattern.test(row.id));
  demand(row.data && typeof row.data === "object" && !Array.isArray(row.data));
  const fields = Object.entries(row.data);
  demand(fields.length > 0 && fields.length <= 64);
  for (const [k, v] of fields) {
    demand(fieldName(k), "RESTRICTED_FIELD");
    demand(
      v === null ||
        typeof v === "boolean" ||
        (typeof v === "number" && Number.isFinite(v) && Math.abs(v) <= Number.MAX_SAFE_INTEGER) ||
        (typeof v === "string" &&
          encoder.encode(v).length <= 16384 &&
          !/(?:PRIVATE KEY|-----BEGIN [A-Z ]*KEY|\bbearer |(?:postgres|mysql|mongodb):\/\/|\0)/i.test(
            v,
          )),
    );
  }
  if (row.member !== undefined)
    demand(
      typeof row.member === "string" &&
        /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.test(row.member),
    );
  if (row.files !== undefined)
    demand(
      Array.isArray(row.files) &&
        row.files.length <= 64 &&
        new Set(row.files).size === row.files.length &&
        row.files.every((v) => typeof v === "string" && idPattern.test(v)),
    );
}
function csvPackage(raw: string, mapping: Mapping, schema: number) {
  const rows = parseCsv(raw);
  const names = rows.shift();
  demand(
    names && new Set(names).size === names.length && names.includes(mapping.key),
    "INVALID_MAPPING",
  );
  demand(
    names.every((k) => allowedName(k.normalize("NFKC").replace(/[\s.-]/g, ""))),
    "RESTRICTED_FIELD",
  );
  const fields = names.filter((k) => k !== mapping.key);
  demand(
    fields.length > 0 &&
      fields.every(
        (k) => k.trim() && fieldName(Object.hasOwn(mapping.rename, k) ? mapping.rename[k]! : k),
      ) &&
      Object.keys(mapping.rename).every((k) => fields.includes(k)),
    "INVALID_MAPPING",
  );
  const keys = fields.map((k) => (Object.hasOwn(mapping.rename, k) ? mapping.rename[k]! : k));
  demand(new Set(keys).size === keys.length, "INVALID_MAPPING");
  const positions = fields.map((k) => names.indexOf(k));
  const index = names.indexOf(mapping.key);
  const records = rows.map((row) => {
    demand(row.length === names.length);
    return {
      id: row[index],
      data: Object.fromEntries(keys.map((k, j) => [k, row[positions[j]!]])),
    };
  });
  return { format: "daydream.source/1", schema, records, files: [] };
}
const fileTypes = [
  "image/png",
  "image/jpeg",
  "image/webp",
  "application/pdf",
  "text/plain",
  "application/octet-stream",
];
export async function prepareImport(
  file: File,
  schema: number,
  mapping: Mapping,
  signal?: AbortSignal,
): Promise<Prepared> {
  signal?.throwIfAborted();
  demand(file.size > 0 && file.size <= maxPackage);
  const raw = new Uint8Array(await file.arrayBuffer());
  signal?.throwIfAborted();
  demand(raw.length === file.size && raw.length <= maxPackage);
  if (encrypted(raw)) return { bytes: raw, sha256: await fingerprint(raw), encrypted: true };
  const contents = decoder.decode(raw);
  let pkg: Source;
  if (/\.csv$/i.test(file.name)) {
    pkg = csvPackage(contents, mapping, schema) as Source;
  } else if (/\.(jsonl|ndjson)$/i.test(file.name)) {
    const records: Source["records"] = [];
    let start = 0;
    // Do not materialize an unbounded line array. Check the count before
    // parsing each non-empty record, including the first line over budget.
    while (start < contents.length) {
      const end = contents.indexOf("\n", start);
      const line = contents.slice(start, end < 0 ? contents.length : end).trim();
      start = end < 0 ? contents.length : end + 1;
      if (!line) continue;
      demand(records.length < 5000 && line.length <= 22 * 1024 * 6, "DATA_PACKAGE_TOO_LARGE");
      if (signal && records.length % 128 === 0) {
        await new Promise<void>((resolve) => setTimeout(resolve, 0));
        signal.throwIfAborted();
      }
      const record = JSON.parse(line);
      validRecord(record);
      records.push(record);
    }
    pkg = { format: "daydream.source/1", schema, records, files: [] };
  } else pkg = JSON.parse(contents);
  checked(pkg, ["format", "schema", "records", "files"]);
  demand(
    pkg.format === "daydream.source/1" &&
      pkg.schema === schema &&
      Array.isArray(pkg.records) &&
      Array.isArray(pkg.files),
  );
  demand(pkg.records.length <= 5000 && pkg.files.length <= 256, "DATA_PACKAGE_TOO_LARGE");
  const ids = new Set<string>();
  for (const row of pkg.records) {
    signal?.throwIfAborted();
    validRecord(row);
    demand(encoder.encode(JSON.stringify({ ...row, files: row.files ?? [] })).length <= 22 * 1024);
    const key = JSON.stringify([row.member?.toLowerCase(), row.id]);
    demand(!ids.has(key), "INVALID_MAPPING");
    ids.add(key);
    demand(!row.member || !row.files?.length, "MEMBER_ATTACHMENT");
  }
  const refs = new Set<string>();
  for (const f of pkg.files) {
    signal?.throwIfAborted();
    checked(f, ["id", "name", "kind", "bytes", "sha256", "content"]);
    demand(
      typeof f.id === "string" &&
        idPattern.test(f.id) &&
        !refs.has(f.id) &&
        typeof f.name === "string" &&
        !!f.name.trim() &&
        encoder.encode(f.name).length <= 255 &&
        !f.name.includes(":") &&
        !/[\\/\p{Cc}]/u.test(f.name) &&
        ![".", ".."].includes(f.name) &&
        fileTypes.includes(f.kind) &&
        typeof f.content === "string" &&
        Number.isSafeInteger(f.bytes) &&
        f.bytes > 0 &&
        f.bytes <= 8 * 1024 * 1024,
    );
    const data = Uint8Array.from(atob(f.content), (v) => v.charCodeAt(0));
    demand(data.length === f.bytes && (await fingerprint(data)) === f.sha256, "CORRUPT_ATTACHMENT");
    if (f.kind === "text/plain") decoder.decode(data);
    if (f.kind === "application/pdf")
      demand(String.fromCharCode(...data.subarray(0, 5)) === "%PDF-");
    refs.add(f.id);
  }
  const existing = new Set(
    pkg.records.flatMap((row) => (row.files ?? []).filter((id) => !refs.has(id))),
  );
  signal?.throwIfAborted();
  const bytes = encoder.encode(JSON.stringify(pkg));
  demand(bytes.length <= maxPackage);
  return {
    bytes,
    encrypted: false,
    sha256: await fingerprint(bytes),
    schema: pkg.schema,
    records: pkg.records.length,
    attachments: pkg.files.length,
    existing: existing.size,
    members: pkg.records.filter((r) => r.member).length,
  };
}

export async function upload(
  api: Service,
  task: DataTask,
  pkg: Prepared,
  signal: AbortSignal,
  notify: (t: DataTask) => void,
) {
  demand(
    task.kind === "import" && task.sha256 === pkg.sha256 && task.total === pkg.bytes.length,
    "BATCH_CONFLICT",
  );
  let current = task;
  while (current.state === "upload" && current.progress < current.total) {
    const start = current.progress;
    demand(Number.isSafeInteger(start) && start >= 0);
    const chunk = pkg.bytes.subarray(start, start + chunkBytes);
    const hash = await fingerprint(chunk);
    signal.throwIfAborted();
    current = await api.upload(task.id, start, base64(chunk), hash);
    signal.throwIfAborted();
    demand(
      current.id === task.id &&
        current.progress === start + chunk.length &&
        current.total === task.total,
      "REVIEW_REQUIRED",
    );
    notify(current);
  }
  return current;
}
export async function download(
  api: Service,
  task: DataTask,
  signal: AbortSignal,
  notify: (n: number) => void,
) {
  demand(
    task.kind === "export" &&
      Number.isSafeInteger(task.total) &&
      task.total > 0 &&
      task.total <= maxPackage + 1024,
  );
  const out = new Uint8Array(task.total);
  let offset = 0;
  while (offset < out.length) {
    signal.throwIfAborted();
    const reply = await api.download(task.id, offset);
    signal.throwIfAborted();
    demand(reply.total === task.total && reply.offset === offset && reply.chunk.length <= 360000);
    const bytes = Uint8Array.from(atob(reply.chunk), (v) => v.charCodeAt(0));
    demand(
      bytes.length > 0 &&
        bytes.length <= Math.min(chunkBytes, out.length - offset) &&
        (await fingerprint(bytes)) === reply.sha256,
      "CORRUPT_DOWNLOAD",
    );
    out.set(bytes, offset);
    offset += bytes.length;
    signal.throwIfAborted();
    notify(offset);
  }
  demand(encrypted(out) && (await fingerprint(out)) === task.sha256, "CORRUPT_DOWNLOAD");
  signal.throwIfAborted();
  return out;
}
export function save(data: BlobPart, name: string) {
  const href = URL.createObjectURL(new Blob([data], { type: "application/octet-stream" }));
  const link = document.createElement("a");
  link.href = href;
  link.download = name;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(href), 30000);
}
