import { type DataMigration, validDataMigrations } from "./data-rules.js";
import { validRecordFunctions, validRecordResource } from "./record-contract.js";

import { validBackground } from "./background.js";
import { validCapture } from "./capture.js";
import { validClipboard } from "./clipboard.js";
import { verifyLocalBusinesses } from "./local-business.js";
import { validLocation } from "./location.js";
import { validMembers } from "./members.js";
import { validModuleServices } from "./module-services.js";
import { validPeerManifest } from "./peer.js";
import { validResourcePrivacy, validVerification } from "./privacy-declaration.js";
import { validWindowRules } from "./windows.js";
export interface Layer {
  role: "frontend" | "local" | "cloud";
  version: string;
  kind: "js" | "wasm";
  interface: number;
  requires: Record<string, number>;
  allow?: string[];
  services?: import("./module-services.js").ModuleService[];
  imports?: string[];
  intents?: import("./local-business.js").BusinessIntent[];
  secure?: ("read" | "send" | "media" | "members")[];
  label?: string;
  sha256: string;
  body?: string;
}
export type Fields = Record<string, "string" | "integer" | "number" | "boolean" | "strings">;
export interface Action {
  name: string;
  layer: string;
  version: number;
  audience: ("ui" | "ai" | "local" | "dream")[];
  permission: string;
  sideEffect: "none" | "write" | "device" | "external" | "payment";
  risk: "low" | "medium" | "high";
  input: Fields;
  output: Fields;
  idempotent: boolean;
  cancelable: boolean;
  errors: string[];
  timeoutMs: number;
  maxCalls: number;
  cloud?: import("./functions.js").FunctionDefinition;
}
export type VerificationRule =
  | { mode: "each" }
  | { mode: "timed"; idleSeconds?: number; maxSeconds?: number };
export interface Resource {
  id: string;
  kind: "database" | "folder";
  location: "local" | "cloud";
  label: string;
  access: "owner" | "function";
  encrypted: boolean;
  /** Optional key-wrapping mode; `"server_password_wrapped"` is unreadable by cloud functions and backups. */
  encryption?: "server" | "server_password_wrapped";
  /** System verification for a local, owner-only encrypted database. */
  verification?: VerificationRule;
  classification: "ordinary" | "private";
  schema?: import("./records.js").RecordSchema;
  privacy?: { purpose: string; contents: string[]; revision: number };
}
export interface Program {
  format: "daydream.dream/1";
  protocolVersion: 5;
  manifestVersion: 1;
  sdk: 5;
  sdkVersion: string;
  version: string;
  defaultFrontend?: string;
  layers: Record<string, Layer>;
  actions: Action[];
  resources: Resource[];
  dataMigrations?: DataMigration[];
  connections?: import("./network.js").NetworkService[];
  background?: import("./background.js").BackgroundDeclaration[];
  capture?: import("./capture.js").CaptureDeclaration[];
  location?: import("./location.js").LocationDeclaration[];
  members?: import("./members.js").MemberDeclaration[];
  clipboard?: import("./clipboard.js").ClipboardDeclaration[];
  notifications?: import("./push.js").NotificationCategory[];
  requirements: {
    /** When set, only platform/device pairs in windowRules are supported. */
    onlyDeclaredHosts?: boolean;
    windowRules?: {
      platform: "windows" | "android" | "web";
      device: "phone" | "tablet" | "desktop";
      windows: ("fullscreen" | "split" | "window")[];
      preferred?: "fullscreen" | "split" | "window";
      /** Web may further distinguish the location of the hotel client backend. */
      backend?: "browser" | "remote";
      inputAny?: ("touch" | "pointer" | "pen")[];
      orientation?: ("portrait" | "landscape")[];
      minWidth?: number;
      minHeight?: number;
      preferredWidth?: number;
      preferredHeight?: number;
      /** A subset of the package's declared required and optional capabilities. */
      required?: string[];
    }[];
    platforms: string[];
    devices: string[];
    windows: string[];
    orientation: string[];
    inputAny: string[];
    minWidth: number;
    minHeight: number;
    preferredWidth: number;
    preferredHeight: number;
    required: string[];
    optional: string[];
    memoryMiB: number;
    offline?: "online" | "verified" | "unlimited";
    localState?: string;
    /** The creator permits a temporary session ledger on limited web sites. */
    temporaryState?: boolean;
  };
}
export type LocalBinding = { session: string; owner: string };
export type Invocation = {
  name: string;
  version: number;
  input: Record<string, unknown>;
  temporaryFile?: true;
};
/** Protocol 5 request for current authenticated limits. Returned fields are
 * in bytes, milliseconds or counts. A missing value is not a grant. */
export function limitsRequest(): Invocation {
  return { name: "env.getLimits", version: 1, input: {} };
}
export const appUpdates = {
  check(subscribe = false): Invocation {
    return { name: "app.checkUpdate", version: 1, input: { subscribe } };
  },
  restart(): Invocation {
    return { name: "app.restart", version: 1, input: {} };
  },
};
export type Transition = { state?: unknown; call?: Invocation; draft?: string };
export type ViewModel = {
  input?: { label: string; limit: number; revision: number };
  size?: "normal" | "large";
  title: string;
  text: string;
  actions: { id: string; label: string }[];
};
export function supportsProgram(m: Record<string, unknown>, allowed: readonly number[] = [5]) {
  return (
    m.format === "daydream.dream/1" &&
    m.protocolVersion === 5 &&
    m.sdk === 5 &&
    m.manifestVersion === 1 &&
    allowed.includes(5)
  );
}
function canonical(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(canonical);
  if (!v || typeof v !== "object") return v;
  return Object.fromEntries(
    Object.entries(v)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([k, x]) => [k, canonical(x)]),
  );
}
async function hash(data: Uint8Array<ArrayBuffer>) {
  const raw = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  return Array.from(raw, (v) => v.toString(16).padStart(2, "0")).join("");
}
export function bytes(layer: Layer) {
  if (!layer.body || layer.body.length > 524288 || !/^[A-Za-z0-9_-]+$/.test(layer.body))
    throw Error("INVALID_PACKAGE");
  return Uint8Array.from(atob(layer.body.replace(/-/g, "+").replace(/_/g, "/")), (s) =>
    s.charCodeAt(0),
  );
}
// Mirror the hotel publication check for fixed, self-only progress reads.
// Runtime consent, current membership and privacy remain hotel decisions.
export function validOwnRead(program: Program) {
  return program.actions.every((action) => {
    const op = action.cloud;
    if (op?.operation !== "readOwn") return true;
    const db = program.resources.find((r) => r.id === op.resource);
    const layer = program.layers[action.layer];
    return (
      Object.keys(op).length === 3 &&
      typeof op.key === "string" &&
      op.key.length > 0 &&
      new TextEncoder().encode(op.key).length <= 96 &&
      !op.key.startsWith("@") &&
      !/\p{Cc}/u.test(op.key) &&
      layer?.role === "cloud" &&
      layer.kind === "wasm" &&
      program.requirements.memoryMiB >= 1 &&
      program.requirements.memoryMiB <= 16 &&
      action.idempotent === true &&
      action.sideEffect === "none" &&
      (action.risk === "medium" || action.risk === "high") &&
      action.audience.length === 1 &&
      action.audience[0] === "ui" &&
      action.input &&
      typeof action.input === "object" &&
      !Array.isArray(action.input) &&
      Object.keys(action.input).length === 0 &&
      db?.kind === "database" &&
      db.location === "cloud" &&
      db.access === "owner" &&
      db.encrypted === false &&
      db.encryption !== "server_password_wrapped" &&
      db.schema?.kv === true
    );
  });
}

function validResourceEncryption(r: Resource) {
  if (r.encryption === undefined) return true;
  if (r.encryption === "server") return r.encrypted === true;
  if (r.encryption === "server_password_wrapped") {
    return r.encrypted === true && r.access !== "function" && r.schema === undefined;
  }
  return false;
}

export async function verifyProgram(program: Program, digest: string) {
  if (
    !supportsProgram({ ...program }) ||
    !validWindowRules(program.requirements) ||
    Object.keys(program.layers).length > 10
  )
    throw Error("INVALID_PACKAGE");
  if (
    program.requirements.localState !== undefined &&
    Object.values(program.layers).filter((layer) => layer.role === "local").length !== 1
  )
    throw Error("INVALID_LOCAL_STATE");
  const allLayers = Object.values(program.layers);
  for (const layer of allLayers) {
    if (layer.secure?.length && layer.role !== "local") throw Error("LAYER_DEPENDENCY_DENIED");
    for (const [id, iface] of Object.entries(layer.requires)) {
      const target = program.layers[id];
      if (
        target?.interface !== iface ||
        !(
          (layer.role === "frontend" && target.role === "local") ||
          (layer.role === "local" && target.role === "cloud")
        )
      )
        throw Error("LAYER_DEPENDENCY_DENIED");
    }
  }
  const hasLocal = allLayers.filter((layer) => layer.role === "local").length >= 1;
  const needsPermission =
    allLayers.some(
      (layer) => layer.role === "cloud" || layer.secure?.length || layer.imports?.length,
    ) ||
    program.resources.length > 0 ||
    (program.connections?.length ?? 0) > 0 ||
    (program.notifications?.length ?? 0) > 0 ||
    (program.clipboard?.length ?? 0) > 0 ||
    (program.members?.length ?? 0) > 0 ||
    (program.location?.length ?? 0) > 0 ||
    (program.capture?.length ?? 0) > 0 ||
    (program.background?.length ?? 0) > 0 ||
    program.requirements.required.length > 0 ||
    program.requirements.optional.length > 0 ||
    program.actions.some((a) => a.permission !== "navigate");
  if (needsPermission && !hasLocal) throw Error("LOCAL_BACKEND_REQUIRED");
  if (!program.resources.every(validVerification)) throw Error("INVALID_VAULT_POLICY");
  if (!program.resources.every(validResourceEncryption)) throw Error("PASSWORD_WRAPPED_UNREADABLE");
  if (!program.resources.every(validResourcePrivacy)) throw Error("PRIVACY_DESCRIPTION_REQUIRED");
  if (!validBackground(program)) throw Error("INVALID_BACKGROUND");
  if (!validCapture(program)) throw Error("INVALID_CAPTURE");
  if (!validLocation(program)) throw Error("INVALID_LOCATION");
  if (!validModuleServices(program)) throw Error("INVALID_MODULE_ACCESS");
  if (!program.resources.every(validRecordResource)) throw Error("INVALID_RECORD");
  if (!validOwnRead(program) || !validRecordFunctions(program)) throw Error("INVALID_FUNCTION");
  if (!validMembers(program)) throw Error("INVALID_MEMBERS");
  if (!validClipboard(program)) throw Error("INVALID_CLIPBOARD");
  if (!validPeerManifest(program)) throw Error("INVALID_DELEGATION");
  if (!validDataMigrations(program.dataMigrations)) throw Error("INVALID_MIGRATION");
  if (
    program.actions.some(
      (a) =>
        a.name.startsWith("compute.") ||
        a.name.startsWith("net.") ||
        a.name.startsWith("background.") ||
        a.name.startsWith("capture.") ||
        a.name.startsWith("location.") ||
        a.name.startsWith("members.") ||
        a.name.startsWith("clipboard.") ||
        a.name.startsWith("notifications.") ||
        ["content.request", "records.request", "env.getLimits"].includes(a.name),
    )
  )
    throw Error("INVALID_PACKAGE");
  verifyLocalBusinesses(program);
  const descriptors = structuredClone(program);
  for (const layer of Object.values(descriptors.layers)) {
    if (layer.role === "cloud") {
      if ("body" in layer) throw Error("INVALID_PACKAGE");
    } else if ((await hash(bytes(layer))) !== layer.sha256) throw Error("LAYER_DIGEST_MISMATCH");
    layer.body = undefined;
  }
  const content = new TextEncoder().encode(JSON.stringify(canonical(descriptors)));
  if ((await hash(content)) !== digest) throw Error("PACKAGE_DIGEST_MISMATCH");
}
export function checkFields(expected: Fields, value: unknown) {
  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).length !== Object.keys(expected).length
  )
    return false;
  return Object.entries(expected).every(([k, type]) => {
    if (!Object.hasOwn(value, k)) return false;
    const v = (value as Record<string, unknown>)[k];
    if (type === "strings") return Array.isArray(v) && v.every((x) => typeof x === "string");
    if (type === "integer") return Number.isSafeInteger(v);
    if (type === "number") return Number.isFinite(v);
    return type === "string" ? typeof v === "string" : type === "boolean" && typeof v === "boolean";
  });
}
