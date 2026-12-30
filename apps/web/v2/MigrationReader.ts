import type {
  ContentRequest,
  PublishedPage,
  PublishedPart,
  PublishedRecord,
} from "../../../platform/sdk/src/content";
import type { Transport } from "../../../platform/sdk/src/host";
import type { Invocation, Program } from "../../../platform/sdk/src/program";
import type { RecordContext } from "../../../platform/sdk/src/records";
import { fieldName, fingerprint } from "./MigrationFiles";

const permitted = (v: unknown): v is string =>
  typeof v === "string" && /^(?!\.{1,2}$)[a-zA-Z0-9._-]{1,100}$/.test(v);
const digest = (v: unknown) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
const integer = (v: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): v is number =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= min && v <= max;
function shape(v: unknown, allowed: string[]): v is Record<string, unknown> {
  return (
    !!v &&
    typeof v === "object" &&
    !Array.isArray(v) &&
    Object.keys(v).every((k) => allowed.includes(k))
  );
}
function check(v: unknown): asserts v {
  if (!v) throw Error("INVALID_CONTENT");
}
const block = 16 * 1024;
const maxFile = 8 * 1024 * 1024;
function request(call: Invocation): ContentRequest {
  const data = call.input;
  if (call.name === "content.request" && call.version === 1 && data) {
    if (data.type === "list" && shape(data, ["type", "offset"]) && integer(data.offset, 0, 5000))
      return { type: "list", offset: data.offset };
    if (
      data.type === "part" &&
      shape(data, ["type", "offset", "asset", "thumbnail"]) &&
      permitted(data.asset) &&
      integer(data.offset, 0, maxFile - 1) &&
      data.offset % block === 0 &&
      (data.thumbnail === undefined || typeof data.thumbnail === "boolean")
    )
      return {
        type: "part",
        asset: data.asset,
        offset: data.offset,
        thumbnail: data.thumbnail === true,
      };
  }
  throw Error("OPERATION_DENIED");
}
function record(raw: unknown): PublishedRecord {
  check(shape(raw, ["id", "data", "files"]) && permitted(raw.id));
  const files = raw.files === undefined ? [] : raw.files;
  check(
    Array.isArray(files) &&
      files.length <= 64 &&
      files.every(permitted) &&
      new Set(files).size === files.length,
  );
  check(raw.data && typeof raw.data === "object" && !Array.isArray(raw.data));
  const fields = Object.entries(raw.data);
  check(
    fields.length > 0 &&
      fields.length <= 64 &&
      fields.every(
        ([k, v]) =>
          fieldName(k) &&
          (v === null ||
            typeof v === "boolean" ||
            (typeof v === "number" &&
              Number.isFinite(v) &&
              Math.abs(v) <= Number.MAX_SAFE_INTEGER) ||
            (typeof v === "string" &&
              v.length <= 16384 &&
              !/(?:PRIVATE KEY|\bbearer |(?:postgres|mysql|mongodb):\/\/|\0)/i.test(v))),
      ),
  );
  return { id: raw.id, data: Object.fromEntries(fields), files };
}
function page(raw: unknown, offset: number): PublishedPage {
  check(
    shape(raw, ["schema", "revision", "records", "next"]) &&
      integer(raw.schema, 1, 100000) &&
      integer(raw.revision) &&
      Array.isArray(raw.records) &&
      raw.records.length <= 50,
  );
  check(
    raw.next === null ||
      (integer(raw.next, offset + 1, 5000) && raw.next === offset + raw.records.length),
  );
  const records = raw.records.map(record);
  check(new Set(records.map((r) => r.id)).size === records.length);
  return { records, schema: raw.schema, revision: raw.revision, next: raw.next };
}
const mimeTypes = new Set([
  "image/jpeg",
  "image/png",
  "image/webp",
  "text/plain",
  "application/pdf",
  "application/octet-stream",
]);
async function part(raw: unknown, offset: number, thumb: boolean): Promise<PublishedPart> {
  check(
    shape(raw, ["content", "sha256", "fileSha256", "bytes", "offset", "mime", "name", "next"]) &&
      raw.offset === offset &&
      integer(raw.bytes, offset + 1, maxFile),
  );
  check(
    typeof raw.name === "string" &&
      raw.name.trim() &&
      raw.name.length <= 255 &&
      !/[\\/:\p{Cc}\p{Cf}]/u.test(raw.name) &&
      ![".", ".."].includes(raw.name),
  );
  check(
    typeof raw.mime === "string" &&
      mimeTypes.has(raw.mime) &&
      (!thumb || raw.mime === "image/jpeg") &&
      typeof raw.content === "string" &&
      raw.content.length <= 21848 &&
      digest(raw.sha256) &&
      digest(raw.fileSha256),
  );
  const data = Uint8Array.from(atob(raw.content), (v) => v.charCodeAt(0));
  const end = offset + data.length;
  check(
    data.length === Math.min(block, raw.bytes - offset) &&
      raw.next === (end < raw.bytes ? end : null),
  );
  check(raw.sha256 === (await fingerprint(data)));
  if (offset === 0 && raw.next === null) check(raw.sha256 === raw.fileSha256);
  return {
    content: raw.content,
    sha256: raw.sha256,
    fileSha256: raw.fileSha256 as string,
    bytes: raw.bytes,
    offset,
    mime: raw.mime,
    name: raw.name,
    next: end < raw.bytes ? end : null,
  };
}
/** Only called by the verified protocol-5 host. No untrusted guest keys
 * are spread into the transport and no raw hotel reply reaches the guest. */
export async function readPublished(
  send: Transport,
  context: RecordContext,
  program: Program,
  source: string,
  call: Invocation,
) {
  if (
    program.protocolVersion !== 5 ||
    program.manifestVersion !== 1 ||
    program.version !== context.version ||
    program.layers[source]?.role !== "frontend" ||
    !program.requirements.required.includes("content.read") ||
    program.actions.some((a) => a.name === call.name)
  )
    throw Error("OPERATION_DENIED");
  const req = request(call);
  const { dream, version, digest, epoch, hostSdkVersion } = context;
  const reply = await send<{ result: unknown; state: string; epoch: number }>("studioContent", {
    dream,
    version,
    digest,
    epoch,
    hostSdkVersion,
    ...(context.dreamCall ? { dreamCall: context.dreamCall } : {}),
    sdk: 5,
    protocolVersion: 5,
    manifestVersion: 1,
    ...req,
  });
  if (reply?.epoch !== epoch) throw Error("DATA_GENERATION_CHANGED");
  if (reply.state !== "CURRENT" && reply.state !== "UPDATE_AVAILABLE")
    throw Error("OPERATION_DENIED");
  check(reply.result && JSON.stringify(reply.result).length < 32768);
  const value =
    req.type === "list"
      ? page(reply.result, req.offset)
      : await part(reply.result, req.offset, !!req.thumbnail);
  return { available: reply.state === "UPDATE_AVAILABLE", value };
}
