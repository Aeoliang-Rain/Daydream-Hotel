import type { Listing } from "../../../platform/sdk/src/client";
import {
  type Environment,
  type Mode,
  type Program,
  supportsLibrary,
  supportsProgram,
} from "../../../platform/sdk/src/index";

type Fit = { blocked?: string; hint?: string; mode?: Mode };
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
export function assess(entry: Listing, env: Environment): Fit {
  const m = entry.manifest;
  if (!m) return { blocked: "缺少运行说明" };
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
  if (r.localState && env.platform === "web") return { blocked: "需要本机客户端存储" };
  if (!r.platforms.includes(env.platform)) return { blocked: `仅支持${labels(r.platforms)}` };
  if (!r.devices.includes(env.device)) return { blocked: `仅支持${labels(r.devices)}` };
  if (!env.input.some((input) => r.inputAny.includes(input)))
    return { blocked: `请使用${labels(r.inputAny)}` };
  const desktop = env.device === "desktop";
  const autoSplit = env.device !== "phone" && env.width >= 560;
  // Match the initial split in Workspace. A tight split can still launch in fullscreen.
  const splitWidth = Math.max(0, Math.floor(env.width * 0.51) - 10);
  const enough = (w: number, h: number) => w >= r.minWidth && h >= r.minHeight;
  const upright = (w: number, h: number) =>
    r.orientation.includes(w > h ? "landscape" : "portrait");
  const full = r.windows.includes("fullscreen");
  const split = autoSplit && r.windows.includes("split");
  const outside = desktop && r.windows.includes("window");
  if (!full && !split && !outside) return { blocked: `需要${labels(r.windows)}` };
  const fitsSplit = split && enough(splitWidth, env.height) && upright(splitWidth, env.height);
  const fitsFull = full && enough(env.width, env.height) && upright(env.width, env.height);
  if (fitsSplit && (desktop || env.orientation === "landscape" || !fitsFull))
    return { mode: "split" };
  if (fitsFull)
    return {
      mode: "fullscreen",
      hint: !fitsSplit && (desktop || !r.windows.includes("split")) ? "全屏打开" : undefined,
    };
  if (outside && enough(env.width, env.height)) return { mode: "window", hint: "独立窗口打开" };
  if (!upright(env.width, env.height)) return { blocked: `请调整为${labels(r.orientation)}` };
  return { blocked: `至少需要 ${r.minWidth} × ${r.minHeight}` };
}
