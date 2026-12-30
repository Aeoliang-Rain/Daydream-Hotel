import type { Account } from "../../../../platform/sdk/src/client";
import type { ConnectionPolicy } from "../connectionInvite";

export type Dict = Record<string, unknown>;
export type Site = {
  product: Account["product"];
  instance: string;
  architecture: "browser" | "compatibility";
  site: "universal" | "hotel";
  connection: ConnectionPolicy;
  hotels?: { instance: string; entry: string; name: string; site: string }[];
  publicPath: string;
  publicOrigin: string;
  authenticated: boolean;
  hasAccounts: boolean;
  modes: Array<"internal" | "external">;
  channel: string;
  version: string;
  offline?: true;
  legal?: import("../LegalView").Policy | null;
  webIsolation: "firefox-container" | "separate-origin";
  approvalOrigin: string;
  webCapabilities: string[];
};
export type Profile = Account & {
  context: string;
  route?: string;
  webCapabilities: string[];
  loginChoices?: Account["loginChoices"] & { localDenied?: string[] };
};
export type FetchCloud = (command: string, data: Dict, signal: AbortSignal) => Promise<unknown>;
export const product = (import.meta.env.VITE_PRODUCT || "traveler") as Account["product"];
export const utf8 = new TextEncoder();
export function encode(v: unknown) {
  const text = JSON.stringify(v);
  if (!text) throw Error("INVALID_INPUT");
  return utf8.encode(text);
}
export function ensure(value: unknown, error = "OPERATION_DENIED"): asserts value {
  if (!value) throw Error(error);
}
export function isDict(value: unknown): value is Dict {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
export function dict(value: unknown, code = "INVALID_INPUT"): Dict {
  ensure(isDict(value), code);
  return value;
}
export function uuid(value: unknown): string {
  ensure(
    typeof value === "string" &&
      /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(value) &&
      value !== "00000000-0000-0000-0000-000000000000",
  );
  return value;
}
export function str(value: unknown): string {
  ensure(typeof value === "string" && !!value);
  return value;
}
export function integer(
  value: unknown,
  minimum = 0,
  maximum = Number.MAX_SAFE_INTEGER,
  code = "INVALID_INPUT",
): number {
  ensure(
    typeof value === "number" &&
      Number.isSafeInteger(value) &&
      value >= minimum &&
      value <= maximum,
    code,
  );
  return value;
}
export function codeOf(e: unknown, fallback = "OPERATION_DENIED") {
  return e instanceof Error && /^[A-Z][A-Z0-9_]{1,63}$/.test(e.message) ? e.message : fallback;
}
export function now() {
  return Math.floor(Date.now() / 1000);
}
export function active(signal: AbortSignal) {
  ensure(!signal.aborted, "CANCELLED");
}
export function base64url(bytes: Uint8Array) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 8192)
    s += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}
export function unbase64url(value: unknown, max: number) {
  const s = str(value);
  ensure(s.length <= Math.ceil((max * 4) / 3) && /^[a-zA-Z0-9_-]+$/.test(s), "INVALID_INPUT");
  const raw = Uint8Array.from(atob(s.replaceAll("-", "+").replaceAll("_", "/")), (c) =>
    c.charCodeAt(0),
  );
  ensure(raw.length <= max && base64url(raw) === s, "INVALID_INPUT");
  return raw;
}
export async function hash(data: Uint8Array<ArrayBuffer>) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  return Array.from(digest, (x) => x.toString(16).padStart(2, "0")).join("");
}
export function same(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b))
    return a.length === b.length && a.every((item, i) => same(item, b[i]));
  if (!isDict(a) || !isDict(b)) return false;
  return (
    Object.keys(a).length === Object.keys(b).length &&
    Object.keys(a).every((k) => Object.hasOwn(b, k) && same(a[k], b[k]))
  );
}
export function retain(p: Profile) {
  const policy = p.loginChoices?.retention;
  return (
    policy?.rememberAccount === true &&
    policy.retainLocalData === true &&
    p.loginChoices?.pending !== true
  );
}
export function remember(p: Profile) {
  return retain(p) && p.loginChoices?.retention?.keepLoggedIn === true && p.product === "traveler";
}
// A user may keep a login without authorizing unattended entry at the
// next cold start. Only the latter permits the offline shell to select it.
export function autoRestore(p: Profile) {
  return remember(p) && p.loginChoices?.retention?.autoLogin === true;
}

export function validateInfo(info: unknown, origin: string, root: string) {
  const site = dict(info, "CONNECTION");
  ensure(
    site.product === product &&
      site.publicOrigin === origin &&
      site.publicPath === root &&
      (site.architecture === "browser" || site.architecture === "compatibility") &&
      (site.site === "hotel" || site.site === "universal") &&
      Array.isArray(site.modes) &&
      Array.isArray(site.webCapabilities) &&
      site.webCapabilities.every((v) => typeof v === "string") &&
      typeof site.authenticated === "boolean" &&
      typeof site.hasAccounts === "boolean",
    "CONNECTION",
  );
  uuid(site.instance);
  return site as unknown as Site;
}
