import type { Environment, Input, Rect, Snapshot } from "../../../platform/sdk/src/index";
import { hotelReachable, native } from "./connection";

const device = (win: Window) => {
  const mobile =
    /Android|iPhone|iPad|Mobile/i.test(win.navigator.userAgent) ||
    (win.navigator.platform === "MacIntel" && win.navigator.maxTouchPoints > 1);
  if (!mobile) return "desktop";
  return Math.min(win.screen.width, win.screen.height) < 600 ? "phone" : "tablet";
};
export const deviceShape = () => device(window);
const coarse = "(any-pointer:coarse)";
const precise = "(any-pointer:fine)";
const penSeen = new WeakSet<Document>();
const density = "(pointer:coarse)";
function inputs(win: Window, pen: boolean): Input[] {
  const inputs: Input[] = [];
  if (win.matchMedia(coarse).matches) inputs.push("touch");
  if (win.matchMedia(precise).matches || !inputs.length) inputs.push("pointer");
  if (pen) inputs.push("pen");
  return inputs;
}
function snapshot(node: HTMLElement, pen: boolean): Snapshot {
  const doc = node.ownerDocument;
  const win = doc.defaultView ?? window;
  const slot = node.closest<HTMLElement>(".dreamSlot");
  const rect = (slot ?? node).getBoundingClientRect();
  const width = Math.round(rect.width);
  const height = Math.round(rect.height);
  const element = slot?.querySelector<HTMLElement>(".hostInsets");
  const style = element ? win.getComputedStyle(element) : null;
  const px = (v: string | undefined) => Math.round(Number.parseFloat(v ?? "0")) || 0;
  const safeArea = {
    left: px(style?.paddingLeft),
    top: px(style?.paddingTop),
    right: px(style?.paddingRight),
    bottom: px(style?.paddingBottom),
  };
  const cap = slot?.querySelector(".capsule")?.getBoundingClientRect();
  const capsule: Rect | null =
    cap?.width && cap.height
      ? {
          x: Math.round(cap.x - rect.x),
          y: Math.round(cap.y - rect.y),
          width: Math.round(cap.width),
          height: Math.round(cap.height),
        }
      : null;
  const mode = slot?.dataset.mode;
  const actual: Environment = {
    platform: native ? (/Android/i.test(navigator.userAgent) ? "android" : "windows") : "web",
    device: device(win),
    layout: width < 540 ? "phone" : width < 900 ? "tablet" : "desktop",
    mode: doc !== document ? "window" : mode === "fullscreen" ? "fullscreen" : "split",
    input: inputs(win, pen || penSeen.has(doc)),
    density: win.matchMedia(density).matches ? "touch" : "compact",
    width,
    height,
    orientation: width > height ? "landscape" : "portrait",
    safeArea,
    capsule,
    deviceOnline: win.navigator.onLine,
    hotelReachable: hotelReachable(),
    visible: !doc.hidden && width > 0 && height > 0 && node.isConnected,
    stage: import.meta.env.DEV ? "debug" : "live",
  };
  const effective = structuredClone(actual);
  if (import.meta.env.DEV && doc === document) {
    const params = new URLSearchParams(location.search);
    const layout = params.get("layout");
    const input = params.get("input");
    const kind = params.get("density");
    const forced = params.get("mode");
    if (layout === "phone" || layout === "tablet" || layout === "desktop")
      effective.device = layout;
    if (input === "touch" || input === "pointer" || input === "pen") effective.input = [input];
    if (input === "mixed") effective.input = ["touch", "pointer", "pen"];
    if (kind === "touch" || kind === "compact") effective.density = kind;
    if (forced === "split" || forced === "fullscreen" || forced === "window")
      effective.mode = forced;
    if (slot?.hasAttribute("data-notch"))
      effective.safeArea = {
        ...safeArea,
        top: Math.max(safeArea.top, 36),
        bottom: Math.max(safeArea.bottom, 20),
      };
    if (["layout", "input", "density", "mode", "insets"].some((k) => params.has(k)))
      effective.stage = "simulation";
  }
  return { actualEnvironment: actual, effectiveEnvironment: effective };
}

// Keep a single publisher for this running dream, even across ownerDocument changes.
export function environment(node: HTMLElement) {
  let cleanup: (() => void) | undefined;
  let pen = false;
  let prior = "";
  const current = () => snapshot(node, pen);
  const listen = (send: (s: Snapshot) => void) => {
    const refresh = () => {
      const s = current();
      const next = JSON.stringify(s);
      if (next === prior) return;
      prior = next;
      send(s);
    };
    const attach = () => {
      cleanup?.();
      const doc = node.ownerDocument;
      const win = doc.defaultView ?? window;
      const slot = node.closest<HTMLElement>(".dreamSlot");
      const observer = new ResizeObserver(refresh);
      observer.observe(slot ?? node);
      const capsule = slot?.querySelector(".capsule");
      if (capsule) observer.observe(capsule);
      const query = [coarse, precise, density].map((q) => win.matchMedia(q));
      const pointer = (e: PointerEvent) => {
        if (!pen && e.isTrusted && e.pointerType === "pen") {
          penSeen.add(doc);
          pen = true;
          refresh();
        }
      };
      for (const q of query) q.addEventListener("change", refresh);
      doc.addEventListener("visibilitychange", refresh);
      doc.addEventListener("pointerdown", pointer, true);
      win.addEventListener("resize", refresh);
      win.addEventListener("online", refresh);
      win.addEventListener("offline", refresh);
      window.addEventListener("hotel-connection", refresh);
      cleanup = () => {
        observer.disconnect();
        for (const q of query) q.removeEventListener("change", refresh);
        doc.removeEventListener("visibilitychange", refresh);
        doc.removeEventListener("pointerdown", pointer, true);
        win.removeEventListener("resize", refresh);
        win.removeEventListener("online", refresh);
        win.removeEventListener("offline", refresh);
        window.removeEventListener("hotel-connection", refresh);
      };
      refresh();
    };
    attach();
    node.addEventListener("ddh-host", attach);
    if (import.meta.env.DEV) window.addEventListener("ddh-simulation", refresh);
    return () => {
      cleanup?.();
      node.removeEventListener("ddh-host", attach);
      if (import.meta.env.DEV) window.removeEventListener("ddh-simulation", refresh);
    };
  };
  return { current, listen };
}
