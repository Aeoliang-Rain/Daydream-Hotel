import type { Listing } from "../../../platform/sdk/src/client";
import {
  type Environment,
  type Mode,
  type Program,
  libraryProtocols,
  protocolVersion,
  selectSurface,
  supportsLibrary,
  supportsProgram,
  windowPolicy,
} from "../../../platform/sdk/src/index";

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
};
export const labels = (items: string[]) =>
  Array.isArray(items) && items.length ? items.map((i) => hostNames[i] ?? i).join("、") : "未声明";
export function requirements(entry: Listing) {
  return entry.manifest?.requirements as Program["requirements"] | undefined;
}

// Preflight uses the host's available surface, not the width of a card or the hotel sidebar.
// The host and hotel must independently revalidate permissions, capabilities and launch geometry.
export function assess(entry: Listing, env: Environment, percent = 49, preferred?: Mode): Fit {
  const m = entry.manifest;
  if (!m) return { blocked: "缺少运行说明" };
  if (entry.protocolHeld) return { blocked: "酒店已安全停用此协议，请联系管理员" };
  const protocol = m.protocolVersion ?? m.sdk;
  if (typeof protocol === "number") {
    if (protocol !== protocolVersion && !libraryProtocols.includes(protocol))
      return { blocked: "当前宿主不支持此协议，请检查客户端更新" };
    if (entry.protocols && !entry.protocols.includes(protocol))
      return { blocked: `酒店未开启协议 ${protocol}，请联系管理员` };
  }
  if (supportsLibrary(m, entry.protocols)) return {};
  if (!supportsProgram(m, entry.protocols)) return { blocked: "当前客户端不支持此版本" };
  const r = requirements(entry);
  if (
    !r ||
    ![r.platforms, r.devices, r.inputAny, r.orientation, r.windows].every(
      (list) => Array.isArray(list) && list.length > 0 && list.every((x) => typeof x === "string"),
    )
  )
    return { blocked: "运行要求不完整" };
  if ((r.localState || m.localObjects === true) && env.platform === "web")
    return { blocked: "需要本机客户端存储" };
  if (!r.platforms.includes(env.platform)) return { blocked: `仅支持${labels(r.platforms)}` };
  if (!r.devices.includes(env.device)) return { blocked: `仅支持${labels(r.devices)}` };
  if (!env.input.some((input) => r.inputAny.includes(input)))
    return { blocked: `请使用${labels(r.inputAny)}` };
  const policy = windowPolicy(r, env);
  const { available, mode } = selectSurface(r, env, spaces(env, r, percent), preferred);
  if (!mode) {
    if (!policy.allowed.length) return { blocked: `需要${labels(r.windows)}` };
    const why = `${labels(policy.allowed)} · ${labels(r.orientation)}，至少 ${r.minWidth} × ${r.minHeight}`;
    return { blocked: `请调整窗口。${why}` };
  }
  const hint =
    mode === "window"
      ? "独立窗口打开"
      : mode === "fullscreen" && (env.device !== "phone" || !policy.allowed.includes("split"))
        ? "全屏打开"
        : undefined;
  return { available, mode, hint };
}
export function spaces(env: Environment, r: Program["requirements"], percent: number) {
  const desktop = env.device === "desktop";
  const height = Math.max(0, env.height - (desktop ? 64 : 0));
  const splitWidth = Math.max(0, Math.floor((env.width * (100 - percent)) / 100) - 10);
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
    fullscreen: { width: env.width, height },
    split: env.device !== "phone" && env.width >= 560 ? { width: splitWidth, height } : undefined,
    window: desktop ? popup : undefined,
  };
}
