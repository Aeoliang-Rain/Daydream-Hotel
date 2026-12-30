import type { Environment, Input, Rect, Snapshot } from "../../../platform/sdk/src/index";
import { layoutFor, projection } from "./EnvironmentPreview";
import { androidForm } from "./HotelDisplay";
import { browserBackend } from "./browser/connection";
import { hostPlatform, hotelReachable } from "./connection";

const device = (win: Window) => {
  if (hostPlatform === "windows") return "desktop";
  const shape = androidForm();
  if (hostPlatform === "android" && shape) return shape;
  const mobile =
    hostPlatform === "android" ||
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
  // Some Android WebViews report only a fine pointer while the touchscreen is
  // also active. Keep the available inputs separate from the preferred density.
  if (win.navigator.maxTouchPoints > 0 || win.matchMedia(coarse).matches) inputs.push("touch");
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
  // Availability describes the host only. Each service must still verify
  // caller identity, hotel policy, OS permission and the traveler's choice.
  const capabilities = ["fileRead"];
  const agent = win.navigator;
  if (typeof agent.mediaDevices?.getUserMedia === "function")
    capabilities.push("captureMicrophone", "captureCamera");
  if (typeof agent.mediaDevices?.getDisplayMedia === "function") capabilities.push("captureScreen");
  if (agent.geolocation) capabilities.push("locationOnce", "locationForeground");
  if (typeof agent.clipboard?.readText === "function") capabilities.push("clipboardReadText");
  if (typeof agent.clipboard?.writeText === "function") capabilities.push("clipboardWriteText");
  const actual: Environment = {
    platform: hostPlatform,
    backend: hostPlatform === "web" ? (browserBackend() ? "browser" : "remote") : "native",
    capabilities,
    device: device(win),
    layout: layoutFor(width),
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
  const params =
    import.meta.env.DEV && doc === document
      ? new URLSearchParams(location.search)
      : new URLSearchParams();
  return projection(
    actual,
    params,
    import.meta.env.DEV && doc === document && !!slot?.hasAttribute("data-notch"),
  );
}

// Keep a single publisher for this running dream, even across ownerDocument changes.
export function environment(node: HTMLElement) {
  let pen = false;
  const current = () => snapshot(node, pen);
  const listen = (send: (s: Snapshot) => void) => {
    let cleanup: (() => void) | undefined;
    let prior = "";
    const refresh = () => {
      const s = current();
      const next = JSON.stringify(s);
      if (next === prior) return;
      prior = next;
      if (import.meta.env.DEV && window.self !== window.top) {
        const slot = node.closest<HTMLElement>(".dreamSlot");
        if (slot && slot.dataset.previewEnv !== next) slot.dataset.previewEnv = next;
      }
      send(s);
    };
    const attach = () => {
      cleanup?.();
      const doc = node.ownerDocument;
      const win = doc.defaultView ?? window;
      const slot = node.closest<HTMLElement>(".dreamSlot");
      const observer = new ResizeObserver(refresh);
      const mutation = new MutationObserver(refresh);
      if (slot)
        mutation.observe(slot, {
          attributes: true,
          attributeFilter: ["data-mode", "data-notch", "hidden"],
        });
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
        mutation.disconnect();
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
