import { validVerification } from "../../../platform/sdk/src/privacy-declaration";
import {
  type Program,
  bytes,
  supportsProgram,
  verifyProgram,
} from "../../../platform/sdk/src/program";
import { invokeWorker } from "./StudioWasm";
import { boundWasm } from "./StudioWasmCheck";
const check = (v: unknown, code = "INVALID_PACKAGE") => {
  if (!v) throw Error(code);
};
const key = (v: string) =>
  typeof v === "string" &&
  v.length <= 64 &&
  v
    .split(".")
    .every((k) => /^[A-Za-z][A-Za-z0-9_-]*$/.test(k) && !["prototype", "constructor"].includes(k));
const text = (v: string, n = 240) =>
  typeof v === "string" &&
  !!v &&
  v.trim() === v &&
  new TextEncoder().encode(v).length <= n &&
  !/[\p{Cc}\p{Cf}]/u.test(v);
const version = (v: string) =>
  typeof v === "string" &&
  v.length <= 128 &&
  /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(
    v,
  );
function set(xs: string[], choices?: string[]) {
  return (
    Array.isArray(xs) &&
    xs.length <= 64 &&
    new Set(xs).size === xs.length &&
    xs.every((v) => key(v) && (!choices || choices.includes(v))) &&
    (!choices || xs.length > 0)
  );
}
function concrete(value: string) {
  const generic =
    /^(?:个人信息|隐私数据|用户数据|用户信息|私人数据|用于优化体验|优化体验|personaldata|private|privatedata|userdata|data|other|todo|tbd|测试数据)$/i;
  return (
    text(value) &&
    [...value].length >= 3 &&
    !generic.test(value.replace(/[^\p{L}\p{N}]/gu, "")) &&
    !/(:\/\/|@|-----begin|bearer |sk-|\d{7})/i.test(value) &&
    / |[^\p{ASCII}]/u.test(value)
  );
}
export async function hash(bytes: Uint8Array<ArrayBuffer>) {
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), (v) =>
    v.toString(16).padStart(2, "0"),
  ).join("");
}
const order = (v: unknown): unknown =>
  Array.isArray(v)
    ? v.map(order)
    : v && typeof v === "object"
      ? Object.fromEntries(
          Object.keys(v)
            .sort()
            .map((k) => [k, order((v as Record<string, unknown>)[k])]),
        )
      : v;
export async function validateSource(raw: string, lock?: string) {
  check(new TextEncoder().encode(raw).length <= 768 * 1024);
  const p = JSON.parse(raw) as Program;
  check(supportsProgram({ ...p }) && version(p.version) && version(p.sdkVersion), "PROTOCOL");
  check(
    Array.isArray(p.actions) &&
      p.actions.length <= 64 &&
      Array.isArray(p.resources) &&
      p.resources.length <= 32,
  );
  const r = p.requirements;
  check(
    set(r.platforms, ["windows", "android", "web"]) &&
      set(r.devices, ["phone", "tablet", "desktop"]) &&
      set(r.windows, ["fullscreen", "split", "window"]) &&
      set(r.inputAny, ["touch", "pointer", "pen"]) &&
      set(r.orientation, ["portrait", "landscape"]) &&
      set(r.required) &&
      set(r.optional) &&
      !r.required.some((k) => r.optional.includes(k)) &&
      Number.isInteger(r.memoryMiB) &&
      r.memoryMiB > 0 &&
      r.memoryMiB <= 256 &&
      [r.minHeight, r.minWidth, r.preferredHeight, r.preferredWidth].every(
        (v) => Number.isInteger(v) && v > 0 && v <= 16384,
      ) &&
      r.preferredHeight >= r.minHeight &&
      r.preferredWidth >= r.minWidth,
  );
  for (const rule of r.windowRules ?? [])
    check(
      r.platforms.includes(rule.platform) &&
        r.devices.includes(rule.device) &&
        set(rule.windows, r.windows),
    );
  for (const resource of p.resources) {
    check(
      key(resource.id) &&
        text(resource.label, 96) &&
        ["database", "folder"].includes(resource.kind) &&
        ["cloud", "local"].includes(resource.location),
    );
    check(validVerification(resource), "INVALID_VAULT_POLICY");
    const privacy = resource.privacy;
    if (resource.classification === "private") {
      if (!privacy) throw Error("PRIVACY_DESCRIPTION_REQUIRED");
      const { contents, purpose, revision } = privacy;
      check(
        Number.isSafeInteger(revision) &&
          revision > 0 &&
          text(purpose) &&
          [...purpose].length >= 3 &&
          Array.isArray(contents) &&
          contents.length > 0 &&
          contents.length <= 16 &&
          new Set(contents).size === contents.length &&
          contents.every((v) => concrete(v) && ![purpose, resource.id, resource.label].includes(v)),
        "PRIVACY_DESCRIPTION_REQUIRED",
      );
    } else
      check(resource.classification === "ordinary" && !privacy, "PRIVACY_DESCRIPTION_REQUIRED");
  }
  check(
    p.defaultFrontend &&
      Object.hasOwn(p.layers, p.defaultFrontend) &&
      p.layers[p.defaultFrontend]?.role === "frontend" &&
      Object.keys(p.layers).length <= 10,
    "FRONTEND_REQUIRED",
  );
  const descriptors = structuredClone(p);
  for (const [name, l] of Object.entries(p.layers)) {
    check(
      key(name) &&
        ["frontend", "local", "cloud"].includes(l.role) &&
        version(l.version) &&
        Number.isInteger(l.interface) &&
        l.interface > 0 &&
        set(l.allow ?? []) &&
        (!l.label || text(l.label, 96)),
    );
    for (const [target, v] of Object.entries(l.requires)) {
      const other = p.layers[target];
      check(
        key(target) &&
          other &&
          other.interface === v &&
          ((l.role === "frontend" && other.role === "local") ||
            (l.role === "local" && other.role === "cloud")),
        "DEPENDENCIES",
      );
    }
    const content = bytes(l);
    if (l.role === "frontend" || (l.role === "local" && l.kind === "js")) {
      check(l.kind === "js");
      const source = new TextDecoder("utf-8", { fatal: true }).decode(content);
      check(
        !source.includes("sourceMappingURL") &&
          !source.includes("-----BEGIN PRIVATE KEY") &&
          !source.includes("\0"),
      );
    } else {
      check(l.kind === "wasm" && content.length <= 384 * 1024, "INVALID_WASM");
    }
    check((await hash(content)) === l.sha256, "LAYER_DIGEST_MISMATCH");
    if (l.kind === "wasm") {
      boundWasm(content, 16 * 16);
      await invokeWorker(content, undefined, 16, 3000, new AbortController().signal);
    }
    for (const name of l.allow ?? []) {
      const a = p.actions.find((x) => x.name === name);
      const targetLayer = a ? p.layers[a.layer] : undefined;
      const direct = a ? Object.hasOwn(l.requires, a.layer) : false;
      const oneHop =
        a && targetLayer?.role === "cloud"
          ? Object.entries(l.requires).some(([mid, iface]) => {
              const local = p.layers[mid];
              return (
                local?.role === "local" &&
                local.interface === iface &&
                local.requires[a.layer] === targetLayer.interface
              );
            })
          : false;
      check(
        a && l.role === "frontend" && (direct || oneHop) && a.audience.includes("ui"),
        "DEPENDENCIES",
      );
    }
    descriptors.layers[name]!.body = undefined;
  }
  check(new Set(p.actions.map((a) => a.name)).size === p.actions.length);
  for (const a of p.actions) {
    check(
      key(a.name) &&
        key(a.permission) &&
        key(a.layer) &&
        !!p.layers[a.layer] &&
        p.layers[a.layer]?.role !== "frontend" &&
        Number.isSafeInteger(a.version) &&
        a.version > 0 &&
        set(a.audience, ["ui", "ai", "dream", "local"]) &&
        Number.isInteger(a.timeoutMs) &&
        a.timeoutMs >= 1 &&
        a.timeoutMs <= 30000 &&
        Number.isInteger(a.maxCalls) &&
        a.maxCalls >= 1 &&
        a.maxCalls <= 100000 &&
        ["none", "write", "device", "external", "payment"].includes(a.sideEffect) &&
        ["low", "medium", "high"].includes(a.risk) &&
        [a.input, a.output].every((fields) => Object.keys(fields).every(key)),
    );
    if (a.cloud?.operation === "connector")
      check(typeof a.cloud.target === "string" && Number.isSafeInteger(a.cloud.ceiling));
  }
  const digest = await hash(new TextEncoder().encode(JSON.stringify(order(descriptors))));
  if (lock !== undefined) {
    const report = JSON.parse(lock);
    check(
      digest === report.packageManifestDigest &&
        report.sdkVersion === p.sdkVersion &&
        Object.keys(report.layers).length === Object.keys(p.layers).length &&
        Object.entries(p.layers).every(([k, v]) => report.layers[k] === v.sha256),
      "PACKAGE_DIGEST_MISMATCH",
    );
  }
  // SDK verification accepts the public projection only. Cloud bytes stay in
  // the tester's local, isolated execution context and never reach the frontend.
  const publicView = structuredClone(p);
  for (const [k, l] of Object.entries(publicView.layers))
    if (l.role === "cloud") {
      const { body: _, ...publicLayer } = l;
      publicView.layers[k] = publicLayer;
    }
  await verifyProgram(publicView, digest);
  return { program: p, digest };
}
