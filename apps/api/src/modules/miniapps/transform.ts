import { randomUUID } from "node:crypto";
import {
  type BusinessRow,
  BusinessValue,
  type DataImport,
  type ManagedData,
  canonicalJcs,
} from "@daydream/contracts";
import { AppException } from "../../lib/http.js";

export function valid(value: unknown, reason: string): asserts value {
  if (!value) throw new AppException("CONFLICT_VERSION", reason);
}
type Shape = ManagedData["versions"][number];
function at(schema: ManagedData, version: number) {
  const v = schema.versions[version - 1];
  valid(v, "HISTORY_GAP");
  return v;
}
function tag(row: Pick<BusinessRow, "entity" | "owner" | "key">) {
  return JSON.stringify([row.entity, row.owner, row.key]);
}

export function reconcile(shape: Shape, rows: BusinessRow[], limit: number) {
  valid(
    rows.length <= Math.min(1000, limit) && Buffer.byteLength(JSON.stringify(rows)) <= 1048576,
    "QUOTA_EXCEEDED",
  );
  const keys = new Set(rows.map(tag));
  valid(
    keys.size === rows.length && new Set(rows.map((r) => r.id)).size === rows.length,
    "DUPLICATE_KEY",
  );
  const references = new Set(
    rows
      .filter((row) => !row.owner && !row.retired)
      .map((row) => JSON.stringify([row.entity, row.key])),
  );
  let refs = 0;
  for (const row of rows) {
    const entity = shape.entities.find((e) => e.name === row.entity);
    valid(entity && (row.owner === null) === (entity.access === "dataset"), "SCOPE_CHANGED");
    if (row.retired) continue;
    const entries = Object.entries(entity.fields);
    valid(
      BusinessValue.safeParse(row.value).success &&
        Object.keys(row.value).length === entries.length,
      "FIELD_SET",
    );
    for (const [field, type] of entries) {
      const value = row.value[field];
      valid(Object.hasOwn(row.value, field), "FIELD_MISSING");
      if (type.endsWith("?") && value === null) continue;
      const base = type.replace(/\?$/, "");
      if (base.startsWith("ref:")) {
        valid(
          typeof value === "string" && references.has(JSON.stringify([base.slice(4), value])),
          "REFERENCE_MISSING",
        );
        refs++;
      } else
        valid(
          base === "integer"
            ? Number.isSafeInteger(value)
            : base === "boolean"
              ? typeof value === "boolean"
              : base === "string" && typeof value === "string",
          "FIELD_TYPE",
        );
    }
  }
  return refs;
}

export function transform(
  active: ManagedData | null,
  target: ManagedData,
  live: BusinessRow[],
  input: DataImport,
  owners: Map<string, string>,
  limit: number,
) {
  const rows = structuredClone(live);
  const counts = { inserted: 0, updated: 0, retired: 0, reused: 0 };
  const steps: string[] = [];
  valid(input.sourceNamespace === target.sourceNamespace, "SOURCE_MISMATCH");
  if (active) {
    valid(
      active.sourceNamespace === target.sourceNamespace &&
        active.schemaVersion <= target.schemaVersion &&
        canonicalJcs(target.versions.slice(0, active.schemaVersion)) ===
          canonicalJcs(active.versions),
      "HISTORY_CHANGED",
    );
    valid(input.mode !== "bootstrap", "TARGET_NOT_EMPTY");
    valid(input.schemaVersion === active.schemaVersion, "DATA_EPOCH_STALE");
    valid(
      (active.schemaVersion !== target.schemaVersion) === (input.mode === "upgrade"),
      "VERSION_MISMATCH",
    );
  } else valid(input.mode === "bootstrap" && !rows.length, "BOOTSTRAP_REQUIRED");
  if (input.mode === "upgrade") valid(input.rows.length === 0, "UPGRADE_INPUT");
  const start = at(target, input.schemaVersion);
  const indexed = new Map(rows.map((row) => [tag(row), row]));
  const seen = new Set<string>();
  for (const record of input.rows) {
    const entity = start.entities.find((e) => e.name === record.entity);
    valid(entity, "ENTITY_UNKNOWN");
    const owner = record.sourceOwner ? owners.get(record.sourceOwner) : null;
    valid(
      entity.access === "private" ? !!owner && input.mode === "bootstrap" : !record.sourceOwner,
      "OWNER_UNBOUND",
    );
    const entry: BusinessRow = {
      id: randomUUID(),
      entity: entity.name,
      owner: owner ?? null,
      key: record.key,
      sourceVersion: record.sourceVersion,
      value: { ...record.value },
      revision: 1,
      retired: false,
    };
    const key = tag(entry);
    valid(!seen.has(key), "DUPLICATE_KEY");
    seen.add(key);
    const old = indexed.get(key);
    if (!old) {
      valid(input.mode !== "retire", "MISSING_KEY");
      rows.push(entry);
      counts.inserted++;
    } else {
      valid(record.sourceVersion >= old.sourceVersion, "SOURCE_STALE");
      if (input.mode === "retire") {
        valid(Object.keys(record.value).length === 0, "RETIRE_LIST_ONLY");
        if (old.retired && old.sourceVersion === record.sourceVersion) {
          counts.reused++;
          continue;
        }
        valid(!old.retired && old.sourceVersion < record.sourceVersion, "SOURCE_CONFLICT");
        old.retired = true;
        old.value = {};
        counts.retired++;
      } else {
        valid(!old.retired, "RETIRED_KEY");
        const same = canonicalJcs(old.value) === canonicalJcs(record.value);
        if (same && record.sourceVersion === old.sourceVersion) {
          counts.reused++;
          continue;
        }
        valid(
          input.mode === "merge" && record.sourceVersion > old.sourceVersion,
          "SOURCE_CONFLICT",
        );
        old.value = entry.value;
        counts.updated++;
      }
      old.sourceVersion = record.sourceVersion;
      old.revision++;
    }
  }
  let references = reconcile(start, rows, limit);
  for (const next of target.versions.slice(input.schemaVersion)) {
    const step = next.step;
    valid(step, "HISTORY_GAP");
    steps.push(step.id);
    for (const row of rows) {
      if (row.retired) continue;
      const value = row.value;
      for (const op of step.operations) {
        if (op.target !== row.entity) continue;
        if (op.op === "default") {
          valid(!Object.hasOwn(value, op.field), "TARGET_EXISTS");
          value[op.field] = op.value;
          continue;
        }
        const from = value[op.field];
        valid(from !== undefined, "FIELD_MISSING");
        if (op.op === "dropAfterMatch") {
          valid(
            typeof from === "boolean" &&
              op.check !== op.field &&
              value[op.check] === op.mapping[from ? "true" : "false"],
            "ASSERTION_FAILED",
          );
          delete value[op.field];
        } else {
          valid(!Object.hasOwn(value, op.into), "TARGET_EXISTS");
          if (op.op === "rename") {
            value[op.into] = from;
            delete value[op.field];
          } else {
            valid(typeof from === "boolean", "FIELD_TYPE");
            value[op.into] = op.mapping[from ? "true" : "false"];
          }
        }
      }
      row.revision++;
    }
    references = reconcile(next, rows, limit);
  }
  return {
    rows,
    report: {
      mode: input.mode,
      from: input.schemaVersion,
      to: target.schemaVersion,
      steps,
      counts,
      sourceRows: input.rows.length,
      total: rows.length,
      references,
      owners: new Set(rows.map((r) => r.owner).filter(Boolean)).size,
    },
  };
}
