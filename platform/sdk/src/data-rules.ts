import type { MigrationStep } from "./migration.js";

export type DataMigration = { from: number; to: number; steps: MigrationStep[] };

const forbidden =
  /token|role|password|passwd|secret|credential|privatekey|apikey|permission|cookie|authorization|prototype|constructor|sessionid|accesskey|authkey/i;
function field(key: unknown) {
  return (
    typeof key === "string" &&
    /^[A-Za-z0-9_]{1,64}$/.test(key) &&
    !forbidden.test(key.replaceAll("_", ""))
  );
}
function validStep(step: MigrationStep) {
  if (!step || !field(step.field) || Object.keys(step).length !== 3) return false;
  if (step.op === "default") {
    const v = step.value;
    return (
      typeof v === "boolean" ||
      (typeof v === "number" && Math.abs(v) <= Number.MAX_SAFE_INTEGER) ||
      (typeof v === "string" &&
        new TextEncoder().encode(v).byteLength <= 16384 &&
        !v.includes("\0") &&
        !v.includes("PRIVATE KEY") &&
        !v.startsWith("Bearer "))
    );
  }
  return (
    ["rename", "booleanState", "stateBoolean"].includes(step.op) &&
    field(step.target) &&
    step.target !== step.field
  );
}

// The signed package declares bounded data conversions. The package digest
// belongs in the activation request, never in its own signed declaration.
export function validDataMigrations(migrations: DataMigration[] = []) {
  if (!Array.isArray(migrations) || migrations.length > 32) return false;
  const seen = new Set<string>();
  for (const rule of migrations) {
    if (!rule || Object.keys(rule).length !== 3) return false;
    const { from, to, steps } = rule;
    const id = `${from}/${to}`;
    if (
      ![from, to].every((x) => Number.isInteger(x) && x >= 1 && x <= 100000) ||
      Math.abs(from - to) > 1 ||
      seen.has(id) ||
      !Array.isArray(steps) ||
      steps.length < 1 ||
      steps.length > 32 ||
      !steps.every(validStep)
    )
      return false;
    seen.add(id);
  }
  return true;
}
