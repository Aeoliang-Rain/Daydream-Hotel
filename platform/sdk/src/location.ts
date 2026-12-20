import type { Invocation } from "./program.js";

/** Continuation never implies OS-level background location. */
export const locationVisibility = Object.freeze({ background: "visibleHotelOnly" as const });
export type LocationMode = "once" | "foreground" | "background";
export type LocationPrecision = "coarse" | "precise";
export type LocationDeclaration = {
  layer: string;
  modes: LocationMode[];
  precision: LocationPrecision[];
  purpose: string;
};
export type LocationFix = {
  latitude: number;
  longitude: number;
  accuracy: number;
  precision: LocationPrecision;
};
export type LocationSettings = {
  precision: LocationPrecision;
  mode: "foreground" | "background";
  intervalMs?: number;
  distanceMeters?: number;
};
export function validLocation(program: {
  location?: LocationDeclaration[];
  layers: Record<string, { role: string }>;
}) {
  const rows = program.location;
  if (rows === undefined) return true;
  const options = (items: unknown, allow: string[]) =>
    Array.isArray(items) &&
    items.length > 0 &&
    items.length <= allow.length &&
    new Set(items).size === items.length &&
    items.every((item) => allow.includes(item));
  return (
    Array.isArray(rows) &&
    rows.length <= 10 &&
    rows.every(
      (r) =>
        r &&
        Object.keys(r).every((k) => ["layer", "modes", "precision", "purpose"].includes(k)) &&
        typeof r.layer === "string" &&
        program.layers[r.layer]?.role === "frontend" &&
        options(r.modes, ["once", "foreground", "background"]) &&
        options(r.precision, ["coarse", "precise"]) &&
        typeof r.purpose === "string" &&
        r.purpose === r.purpose.trim() &&
        Array.from(r.purpose).length >= 4 &&
        Array.from(r.purpose).length <= 160 &&
        !/[\p{Cc}\u202a-\u202e\u2066-\u2069]/u.test(r.purpose),
    ) &&
    new Set(rows.map((r) => r.layer)).size === rows.length
  );
}
function action(name: string, input: Record<string, unknown>): Invocation {
  return { name: `location.${name}`, version: 1, input };
}
/** Only an explicit foreground interaction starts a session. Positions arrive
 * through receive({name:"location.position", value:{watch,fix}}). */
export const location = {
  status: (mode: LocationMode, precision: LocationPrecision) =>
    action("status", { mode, precision }),
  once: (precision: LocationPrecision) => action("once", { mode: "once", precision }),
  watch: (options: LocationSettings) => action("watch", { ...options }),
  stop: () => action("stop", {}),
};
