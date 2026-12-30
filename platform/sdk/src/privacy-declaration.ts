import type { Resource } from "./program.js";
export function validVerification(r: Resource) {
  const rule = r.verification;
  if (rule === undefined) return true;
  if (
    !rule ||
    typeof rule !== "object" ||
    Array.isArray(rule) ||
    r.kind !== "database" ||
    r.encrypted !== true ||
    r.access !== "owner" ||
    r.location !== "local"
  )
    return false;
  if (rule.mode === "each") return Object.keys(rule).length === 1;
  const within = (n: unknown, max: number) =>
    n === undefined || (typeof n === "number" && Number.isInteger(n) && n > 0 && n <= max);
  return (
    rule.mode === "timed" &&
    Object.keys(rule).every((k) => ["mode", "idleSeconds", "maxSeconds"].includes(k)) &&
    within(rule.idleSeconds, 300) &&
    within(rule.maxSeconds, 86400)
  );
}
const generic = new Set([
  "个人信息",
  "隐私数据",
  "用户数据",
  "用户信息",
  "私人数据",
  "用于优化体验",
  "提高用户体验",
  "优化用户体验",
  "业务需要",
  "功能需要",
  "提供服务",
  "用于测试",
  "improveuserexperience",
  "providebetterservice",
  "优化体验",
  "personaldata",
  "private",
  "privatedata",
  "userdata",
  "data",
  "other",
  "todo",
  "tbd",
  "测试数据",
]);
function label(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.trim() === value &&
    [...value].length >= 3 &&
    new TextEncoder().encode(value).length <= 240 &&
    !/[\p{Cc}\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/u.test(value)
  );
}
function concrete(text: unknown) {
  if (!label(text)) return false;
  const key = text.toLowerCase().replace(/[^\p{Alphabetic}\p{Number}]/gu, "");
  return (
    key.length > 0 &&
    !generic.has(key) &&
    !/(?:@|:\/\/|-----begin|bearer |sk-|\d{7,})/i.test(text) &&
    (/[^\p{ASCII}]/u.test(text) || text.includes(" "))
  );
}
/** Used by the compiler, independent package verification and release review.
 * Structured labels describe categories only, never sample record values. */
export function validResourcePrivacy(r: Resource) {
  if (r.classification === "ordinary") return r.privacy === undefined;
  const p = r.privacy;
  return (
    r.classification === "private" &&
    !!p &&
    Object.keys(p).every((k) => ["contents", "revision", "purpose"].includes(k)) &&
    concrete(p.purpose) &&
    p.purpose !== r.label &&
    p.purpose !== r.id &&
    Number.isInteger(p.revision) &&
    p.revision > 0 &&
    p.revision <= 4294967295 &&
    Array.isArray(p.contents) &&
    p.contents.length > 0 &&
    p.contents.length <= 16 &&
    new Set(p.contents).size === p.contents.length &&
    p.contents.every((x) => concrete(x) && x !== p.purpose && x !== r.label && x !== r.id)
  );
}
