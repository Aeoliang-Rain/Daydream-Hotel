import type { Environment, Mode } from "./index.js";
import type { Program } from "./program.js";

type Requirements = Program["requirements"];
type Form = Pick<Environment, "platform" | "device" | "backend">;
type Dimensions = Pick<Environment, "width" | "height">;
const modes: Mode[] = ["fullscreen", "split", "window"];

const keys = new Set([
  "platform",
  "device",
  "backend",
  "windows",
  "preferred",
  "inputAny",
  "orientation",
  "minWidth",
  "minHeight",
  "preferredWidth",
  "preferredHeight",
  "required",
]);

export function validWindowRules(r: Requirements): boolean {
  if (!r || (r.onlyDeclaredHosts !== undefined && typeof r.onlyDeclaredHosts !== "boolean"))
    return false;
  const { windowRules: rules = [] } = r;
  if (!Array.isArray(rules) || rules.length > 12 || (r.onlyDeclaredHosts && !rules.length))
    return false;
  if (
    rules.length &&
    ![r.platforms, r.devices, r.windows, r.orientation, r.inputAny, r.required, r.optional].every(
      Array.isArray,
    )
  )
    return false;
  const distinct = (xs: string[], supported: string[], empty = false) =>
    Array.isArray(xs) &&
    (empty || xs.length > 0) &&
    xs.length === new Set(xs).size &&
    xs.every((x) => typeof x === "string" && supported.includes(x));
  const validSize = (v: number) => Number.isInteger(v) && v > 0 && v <= 16384;
  const seen = new Set<string>();
  for (const rule of rules) {
    if (!rule || typeof rule !== "object" || Object.keys(rule).some((k) => !keys.has(k)))
      return false;
    const { platform, device, backend, windows, preferred, orientation, inputAny, required } = rule;
    const key = [platform, device, backend].join("/");
    if (
      seen.has(key) ||
      !["windows", "android", "web"].includes(platform) ||
      !["phone", "tablet", "desktop"].includes(device) ||
      !r.platforms.includes(platform) ||
      !r.devices.includes(device) ||
      (backend !== undefined && (platform !== "web" || !["browser", "remote"].includes(backend))) ||
      !distinct(windows, r.windows) ||
      windows.some(
        (mode) =>
          !modes.includes(mode) ||
          (mode === "window" && device !== "desktop") ||
          (mode === "split" && device === "phone"),
      ) ||
      (preferred !== undefined && !windows.includes(preferred)) ||
      (orientation !== undefined && !distinct(orientation, r.orientation)) ||
      (inputAny !== undefined && !distinct(inputAny, r.inputAny)) ||
      (required !== undefined && !distinct(required, [...r.required, ...r.optional], true)) ||
      [rule.minHeight, rule.minWidth, rule.preferredHeight, rule.preferredWidth].some(
        (v) => v !== undefined && !validSize(v),
      ) ||
      (rule.minWidth ?? r.minWidth) > (rule.preferredWidth ?? r.preferredWidth) ||
      (rule.minHeight ?? r.minHeight) > (rule.preferredHeight ?? r.preferredHeight)
    )
      return false;
    seen.add(key);
  }
  return true;
}

function hostRule(r: Requirements, env: Form) {
  const rules = r.windowRules?.filter(
    (x) => x.platform === env.platform && x.device === env.device,
  );
  return (
    rules?.find((x) => x.backend === env.backend) ?? rules?.find((x) => x.backend === undefined)
  );
}

/** Resolve layout and mandatory capabilities independently of authorization.
 * An explicit Web backend rule takes precedence over a generic Web rule. */
export function hostRequirements(r: Requirements, env: Form): Requirements {
  const rule = hostRule(r, env);
  if (!rule) return r.onlyDeclaredHosts ? { ...r, windows: [] } : r;
  return {
    ...r,
    windows: rule.windows,
    orientation: rule.orientation ?? r.orientation,
    inputAny: rule.inputAny ?? r.inputAny,
    minWidth: rule.minWidth ?? r.minWidth,
    minHeight: rule.minHeight ?? r.minHeight,
    preferredWidth: rule.preferredWidth ?? r.preferredWidth,
    preferredHeight: rule.preferredHeight ?? r.preferredHeight,
    required: rule.required ?? r.required,
    optional: rule.required
      ? [...r.required, ...r.optional].filter((cap) => !rule.required?.includes(cap))
      : r.optional,
  };
}

export function windowPolicy(r: Requirements, env: Form) {
  const rule = hostRule(r, env);
  const allowed = modes.filter(
    (m) =>
      (!r.onlyDeclaredHosts || !!rule) &&
      r.windows.includes(m) &&
      (!rule || rule.windows.includes(m)) &&
      (m !== "window" || env.device === "desktop") &&
      (m !== "split" || env.device !== "phone"),
  );
  return { allowed, preferred: rule?.preferred };
}

export function surfaceFailures(requirements: Requirements, env: Environment) {
  const r = hostRequirements(requirements, env);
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
