import type { Environment, Layout, Snapshot } from "../../../platform/sdk/src/index";

export function layoutFor(width: number): Layout {
  return width < 540 ? "phone" : width < 900 ? "tablet" : "desktop";
}
const form = (v: string | null): v is Layout => v === "phone" || v === "tablet" || v === "desktop";
/** Preview overlays describe only rendering and controls. Platform, connectivity,
 * entitlement, secrets and policy limits always come from the actual host. */
export function projection(actual: Environment, params: URLSearchParams, notch: boolean): Snapshot {
  const effective = structuredClone(actual);
  const device = params.get("layout");
  const content = params.get("content");
  const input = params.get("input");
  const density = params.get("density");
  const mode = params.get("mode");
  if (form(device)) effective.device = device;
  if (form(content)) effective.layout = content;
  if (input === "touch" || input === "pen" || input === "pointer") effective.input = [input];
  if (input === "mixed") effective.input = ["touch", "pointer", "pen"];
  if (input && ["mixed", "touch", "pen", "pointer"].includes(input))
    effective.density = input === "pointer" ? "compact" : "touch";
  if (density === "touch" || density === "compact") effective.density = density;
  if (mode === "split" || mode === "fullscreen" || mode === "window") effective.mode = mode;
  if (notch) {
    effective.safeArea.top = Math.max(actual.safeArea.top, 36);
    effective.safeArea.bottom = Math.max(actual.safeArea.bottom, 20);
  }
  if (
    notch ||
    params.get("size") === "manual" ||
    form(device) ||
    form(content) ||
    ["mixed", "touch", "pen", "pointer"].includes(input ?? "") ||
    density === "touch" ||
    density === "compact" ||
    mode === "split" ||
    mode === "fullscreen" ||
    mode === "window"
  )
    effective.stage = "simulation";
  return { actualEnvironment: actual, effectiveEnvironment: effective };
}
