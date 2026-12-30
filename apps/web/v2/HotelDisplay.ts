import type { Environment, Program } from "../../../platform/sdk/src/index";
import { hostRequirements } from "../../../platform/sdk/src/windows";

type Direction = "shell" | "portrait" | "landscape" | "both";
type Form = "phone" | "tablet";
let direction: Direction = "shell";
let port: MessagePort | undefined;
let form: Form | undefined;

export function androidForm() {
  return form;
}

export function updateDisplay(next: Direction) {
  if (direction === next) return;
  direction = next;
  port?.postMessage(next);
}

// A dedicated port is sent by Android to the trusted local top-level page, never
// forwarded to a dream. Neither the form nor the orientation is an identity claim.
export function connectDisplay() {
  if (window.top !== window) return;
  const receive = (message: MessageEvent) => {
    if (
      !message.isTrusted ||
      message.source !== null ||
      message.data !== "daydream-display-1" ||
      message.ports.length !== 1
    )
      return;
    const channel = message.ports[0]!;
    port?.close();
    port = channel;
    channel.onmessage = (event) => {
      if (channel !== port || (event.data !== "phone" && event.data !== "tablet")) return;
      if (form === event.data) return;
      form = event.data;
      window.dispatchEvent(new Event("resize"));
    };
    channel.postMessage(direction);
  };
  window.addEventListener("message", receive);
  return () => {
    window.removeEventListener("message", receive);
    port?.close();
    port = undefined;
    form = undefined;
  };
}

export function displayDirection(
  env: Environment | undefined,
  requirements?: Program["requirements"],
): Direction {
  if (
    !env ||
    env.platform !== "android" ||
    env.device !== "phone" ||
    env.stage === "simulation" ||
    !requirements
  )
    return "shell";
  const { orientation } = hostRequirements(requirements, env);
  const landscape = orientation.includes("landscape");
  const portrait = orientation.includes("portrait");
  if (landscape && portrait) return "both";
  return landscape ? "landscape" : "portrait";
}

// Only native phones can request a host rotation before an orientation-locked
// dream starts. The running surface still receives the measured dimensions.
export function phoneViewport(env: Environment, requirements: Program["requirements"]) {
  const { width, height } = env;
  const requested = displayDirection(env, requirements);
  const rotate =
    (requested === "landscape" && width < height) || (requested === "portrait" && width > height);
  return rotate ? { width: height, height: width } : { width, height };
}

// Use the same integer percentage for preflight, the separator and the actual pane.
// A narrow desktop or portrait tablet may need to give more room to the dream.
export function splitPosition(
  env: Environment,
  raw: Program["requirements"] | undefined,
  percent: number,
) {
  const r = raw && hostRequirements(raw, env);
  const height = Math.max(0, env.height - (env.device === "desktop" ? 64 : 0));
  const width = env.width;
  const minWidth = Math.max(
    180,
    r?.minWidth ?? 0,
    r && !r.orientation.includes("portrait") ? height + 1 : 0,
  );
  const maxWidth = r && !r.orientation.includes("landscape") ? height : width;
  const lower = Math.max(35, Math.ceil((100 * (width - 10 - maxWidth)) / Math.max(1, width)));
  const upper = Math.min(68, Math.floor((100 * (width - 10 - minWidth)) / Math.max(1, width)));
  const possible = width >= 560 && env.device !== "phone" && lower <= upper;
  const value = possible ? Math.max(lower, Math.min(upper, percent)) : percent;
  return {
    value,
    lower: possible ? lower : 35,
    upper: possible ? upper : 68,
    space: possible
      ? { width: Math.max(0, Math.floor((width * (100 - value)) / 100) - 10), height }
      : undefined,
  };
}
