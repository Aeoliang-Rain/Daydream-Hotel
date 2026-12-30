import type { Listing } from "../../../platform/sdk/src/client";
import {
  type Capabilities,
  type Environment,
  type Mode,
  type Program,
  hostRequirements,
  protocolVersion,
  selectSurface,
  supportsProgram,
  validWindowRules,
  windowPolicy,
} from "../../../platform/sdk/src/index";
import { phoneViewport, splitPosition } from "./HotelDisplay";

type Fit = { blocked?: string; hint?: string; mode?: Mode; available?: Mode[] };
export const hostNames: Record<string, string> = {
  windows: "Windows",
  android: "Android",
  web: "网页",
  desktop: "桌面",
  tablet: "平板",
  phone: "手机",
  touch: "触摸",
  pointer: "键鼠",
  pen: "触控笔",
  window: "独立窗口",
  fullscreen: "全屏",
  split: "分栏",
  portrait: "竖屏",
  landscape: "横屏",
  browser: "浏览器本地运行",
  remote: "兼容性网页",
  fileRead: "读取所选文件",
  "content.read": "读取已发布内容",
  captureCamera: "摄像头",
  captureMicrophone: "麦克风",
  captureScreen: "屏幕采集",
  locationOnce: "单次定位",
  locationForeground: "前台定位",
  clipboardReadText: "读取剪贴板文字",
  clipboardWriteText: "写入剪贴板文字",
};
export const labels = (items: string[]) =>
  Array.isArray(items) && items.length ? items.map((i) => hostNames[i] ?? i).join("、") : "未声明";
export function requirements(entry: Listing) {
  return entry.manifest?.requirements as Program["requirements"] | undefined;
}

// Only the ordinary, online session journal can run in a server-hosted
// browser session. A persistent object store or vault must never fall back.
export function sessionJournal(entry: Listing) {
  const r = requirements(entry);
  return (
    r?.temporaryState === true &&
    !!r.localState &&
    r.offline === "online" &&
    entry.manifest.localObjects !== true
  );
}

const siteScopes: Record<string, string> = {
  fileRead: "files",
  fileUpload: "fileUpload",
  fileDelete: "files",
  captureCamera: "camera",
  captureMicrophone: "microphone",
  captureScreen: "screenCapture",
  locationOnce: "location",
  locationForeground: "location",
  clipboardReadText: "clipboard",
  clipboardWriteText: "clipboard",
  read: "records",
  write: "records",
  notifyLocal: "notifications",
  notifyRemote: "notifications",
  localCompute: "localCompute",
  localState: "localState",
  mediaPlayback: "mediaPlayback",
  backgroundRun: "backgroundRun",
  cloudCompute: "functions",
  dreamInvoke: "delegation",
};
function siteFailure(entry: Listing, r: Program["requirements"], enabled: readonly string[]) {
  const scopes = new Set(["dreams"]);
  if (entry.manifest.localModule === true) scopes.add("localCompute");
  if (entry.manifest.playsAudio === true) scopes.add("mediaPlayback");
  if (entry.manifest.managedRecords === true) scopes.add("records");
  if (r.localState || entry.manifest.localObjects === true) scopes.add("localState");
  for (const cap of r.required) if (Object.hasOwn(siteScopes, cap)) scopes.add(siteScopes[cap]!);
  if ([...scopes].some((scope) => !enabled.includes(scope)))
    return "未启用所需站点能力，请核对运营者开放范围与本次登录时的选择。";
}

export type HostPolicy = Pick<Capabilities, "available" | "denied">;
const deviceCaps = new Set([
  "fileRead",
  "captureCamera",
  "captureMicrophone",
  "captureScreen",
  "locationOnce",
  "locationForeground",
  "clipboardReadText",
  "clipboardWriteText",
]);
// These signals require a separate user decision at runtime. They never
// authorize opening a device, reading data or executing a function.
const reviewable = new Set([
  "CONSENT_REQUIRED",
  "FOREGROUND_GESTURE_REQUIRED",
  "NETWORK_TARGET_CONSENT_REQUIRED",
  "FUNCTION_CONSENT_REQUIRED",
]);
export function requiresPolicy(entry: Listing, env: Environment): boolean {
  const r = requirements(entry);
  return Boolean(r && validWindowRules(r) && hostRequirements(r, env).required?.length);
}
export function unavailableCapability(
  r: Program["requirements"],
  env: Environment,
  policy?: HostPolicy,
): string | undefined {
  for (const name of r.required ?? []) {
    if (deviceCaps.has(name) && env.capabilities && !env.capabilities.includes(name))
      return `当前设备不支持${labels([name])}`;
    if (!policy) continue;
    const cap = name === "content.read" ? "read" : name;
    const reason = policy.denied?.[cap];
    if (reason && !reviewable.has(reason)) return `酒店已限制${labels([name])}`;
    if (!reason && !policy.available.includes(cap)) return `无法核实必需能力 · ${labels([name])}`;
  }
}

// Preflight uses actual host capabilities even when layout is projected.
// The host and hotel independently revalidate grants at use time.
export function assess(
  entry: Listing,
  env: Environment,
  percent = 49,
  preferred?: Mode,
  access?: HostPolicy,
  webCapabilities?: readonly string[],
): Fit {
  const m = entry.manifest;
  if (!m) return { blocked: "缺少运行说明" };
  if (entry.protocolHeld) return { blocked: "酒店已安全停用此协议，请联系管理员" };
  if (m.protocolVersion !== protocolVersion || m.sdk !== protocolVersion)
    return { blocked: "当前宿主不支持此协议，请检查客户端更新" };
  if (entry.protocols && !entry.protocols.includes(protocolVersion))
    return { blocked: "酒店未开启此协议，请联系管理员" };
  if (!supportsProgram(m, entry.protocols)) return { blocked: "当前客户端不支持此清单格式" };
  const raw = requirements(entry);
  if (
    !raw ||
    ![raw.platforms, raw.devices, raw.inputAny, raw.orientation, raw.windows].every(
      (list) => Array.isArray(list) && list.length > 0 && list.every((x) => typeof x === "string"),
    ) ||
    ![raw.minWidth, raw.minHeight, raw.preferredWidth, raw.preferredHeight].every(
      (size) => Number.isInteger(size) && size > 0 && size <= 16384,
    ) ||
    raw.minWidth > raw.preferredWidth ||
    raw.minHeight > raw.preferredHeight ||
    !Array.isArray(raw.required) ||
    !Array.isArray(raw.optional) ||
    !validWindowRules(raw)
  )
    return { blocked: "运行要求不完整" };
  const r = hostRequirements(raw, env);
  if (!r.platforms.includes(env.platform)) return { blocked: `仅支持${labels(r.platforms)}` };
  if (!r.devices.includes(env.device)) return { blocked: `仅支持${labels(r.devices)}` };
  if (!r.windows.length) return { blocked: "此版本未声明支持当前宿主与设备组合" };
  if (env.platform === "web" && m.localVerification === true)
    return { blocked: "此加密仓需要系统身份验证，请使用受支持的本机客户端" };
  if (
    (r.localState || m.localObjects === true) &&
    env.platform === "web" &&
    env.backend !== "browser" &&
    !sessionJournal(entry)
  )
    return { blocked: "需要本地存储，请使用浏览器本地运行模式或本机客户端" };
  if (!env.input.some((input) => r.inputAny.includes(input)))
    return { blocked: `请使用${labels(r.inputAny)}` };
  const blocked =
    (env.platform === "web" && webCapabilities
      ? siteFailure(entry, r, webCapabilities)
      : undefined) ?? unavailableCapability(r, env, access);
  if (blocked) return { blocked };
  const policy = windowPolicy(r, env);
  const { available, mode } = selectSurface(r, env, spaces(env, r, percent), preferred);
  if (!mode) {
    if (!policy.allowed.length) return { blocked: `需要${labels(r.windows)}` };
    const why = `${labels(policy.allowed)} · ${labels(r.orientation)}，至少 ${r.minWidth} × ${r.minHeight}`;
    return { blocked: `请调整窗口。${why}` };
  }
  const hint =
    mode === "window"
      ? "独立窗口运行"
      : mode === "fullscreen" && (env.device !== "phone" || !policy.allowed.includes("split"))
        ? "全屏运行"
        : undefined;
  return { available, mode, hint };
}
export function spaces(env: Environment, r: Program["requirements"], percent: number) {
  const desktop = env.device === "desktop";
  const height = Math.max(0, env.height - (desktop ? 64 : 0));
  const split = splitPosition(env, r, percent).space;
  const winW = Math.max(1, window.screen.availWidth || env.width);
  const winH = Math.max(1, (window.screen.availHeight || env.height) - 48);
  const width = Math.min(winW, r.preferredWidth);
  const tall = Math.min(winH, r.preferredHeight);
  const popup =
    r.orientation.length === 2 || r.orientation.includes(width > tall ? "landscape" : "portrait")
      ? { width, height: tall }
      : r.orientation.includes("landscape")
        ? { width: Math.min(winW, Math.max(width, tall + 1)), height: tall }
        : { width, height: Math.min(winH, Math.max(width, tall)) };
  return {
    fullscreen: env.device === "phone" ? phoneViewport(env, r) : { width: env.width, height },
    split,
    window: desktop ? popup : undefined,
  };
}
