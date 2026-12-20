import type { Environment, Mode } from "./index.js";
import type { Program } from "./program.js";

type Requirements = Program["requirements"];
type Form = Pick<Environment, "platform" | "device">;
type Dimensions = Pick<Environment, "width" | "height">;
const modes: Mode[] = ["fullscreen", "split", "window"];

export function windowPolicy(r: Requirements, env: Form) {
  const rule = r.windowRules?.find((x) => x.platform === env.platform && x.device === env.device);
  const allowed = modes.filter(
    (m) =>
      r.windows.includes(m) &&
      (!rule || rule.windows.includes(m)) &&
      (m !== "window" || env.device === "desktop") &&
      (m !== "split" || env.device !== "phone"),
  );
  return { allowed, preferred: rule?.preferred };
}

export function surfaceFailures(r: Requirements, env: Environment) {
  const reasons: string[] = [];
  if (!r.platforms.includes(env.platform)) reasons.push("PLATFORM");
  if (!r.devices.includes(env.device)) reasons.push("DEVICE");
  if (!env.input.some((x) => r.inputAny.includes(x))) reasons.push("INPUT");
  if (!windowPolicy(r, env).allowed.includes(env.mode)) reasons.push("MODE");
  if (!r.orientation.includes(env.width > env.height ? "landscape" : "portrait"))
    reasons.push("ORIENTATION");
  if (env.width < r.minWidth || env.height < r.minHeight) reasons.push("SIZE");
  return reasons;
}

/** Supply the space available to content in each candidate host, excluding host chrome.
 * The effective preview affects geometry and interaction only. SDK permissions are checked separately. */
export function selectSurface(
  r: Requirements,
  env: Environment,
  spaces: Partial<Record<Mode, Dimensions>>,
  choice?: Mode,
) {
  const policy = windowPolicy(r, env);
  const available = policy.allowed.filter((mode) => {
    const size = spaces[mode];
    return !!size && !surfaceFailures(r, { ...env, ...size, mode }).length;
  });
  const split = env.device === "desktop" || (env.device === "tablet" && env.width > env.height);
  const defaults: Mode[] = split
    ? ["split", "fullscreen", "window"]
    : ["fullscreen", "split", "window"];
  const mode = [choice, policy.preferred, ...defaults].find(
    (m) => m !== undefined && available.includes(m),
  );
  return { available, mode };
}
