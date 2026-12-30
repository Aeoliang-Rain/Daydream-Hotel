/** Shared release tooling and client-side preflight. Hotel validation and
 * the published edition's grants remain authoritative for every operation. */
import type { Program, Resource } from "./program.js";
import type { RecordSchema } from "./records.js";

const object = (value: unknown): value is Record<string, unknown> =>
  !!value && typeof value === "object" && !Array.isArray(value);
const only = (value: unknown, keys: string[]) =>
  object(value) && Object.keys(value).every((key) => keys.includes(key));
const name = (s: string) =>
  /^[a-zA-Z][a-zA-Z0-9_]{0,47}$/.test(s) &&
  ![
    "constructor",
    "prototype",
    "id",
    "epoch",
    "owner",
    "revision",
    "dream",
    "member",
    "account",
    "instance",
    "resource",
    "traveler",
    "version",
  ].includes(s);
const version = (v: number) => Number.isInteger(v) && v > 0 && v <= 4294967295;
const optional = (v: unknown) => v === undefined || typeof v === "boolean";

// Keep the portable SDK grammar identical to the hotel's prepared query
// language. A query may name one visible UUID relation and six typed inputs.
function validQuery(sql: string, tables: NonNullable<RecordSchema["tables"]>) {
  if (typeof sql !== "string" || sql.length > 1024 || [...sql].some((c) => c.charCodeAt(0) > 127))
    return false;
  const words = sql.trim().split(/[ \n\r\t\f]+/);
  const [verb, projection, from, table] = words;
  if (
    verb !== "SELECT" ||
    !projection ||
    from !== "FROM" ||
    !table ||
    !Object.hasOwn(tables, table)
  )
    return false;
  const columns = tables[table]?.columns ?? {};
  const scalar = (key: string) => Object.hasOwn(columns, key) && columns[key]?.type !== "json";
  if (projection !== "*" && projection !== "COUNT(*)") {
    const fields = projection.split(",");
    if (fields.length > 16 || new Set(fields).size !== fields.length || !fields.every(scalar))
      return false;
  }
  let pos = 4;
  if (words[pos] === "JOIN") {
    const other = words[pos + 1];
    const [foreign, reference, extra] = words[pos + 3]?.split("=") ?? [];
    if (
      !other ||
      !Object.hasOwn(tables, other) ||
      words[pos + 2] !== "ON" ||
      !foreign ||
      !scalar(foreign) ||
      columns[foreign]?.type !== "uuid" ||
      reference !== `${other}.id` ||
      extra !== undefined
    )
      return false;
    pos += 4;
  }
  if (pos === words.length) return true;
  if (words[pos++] !== "WHERE") return false;
  const params = new Set<string>();
  const fields = new Set<string>();
  for (;;) {
    const [field, param, extra] = words[pos++]?.split("=:") ?? [];
    if (
      !field ||
      !param ||
      !scalar(field) ||
      !name(param) ||
      extra !== undefined ||
      params.size >= 6 ||
      params.has(param) ||
      fields.has(field)
    )
      return false;
    params.add(param);
    fields.add(field);
    if (pos === words.length) return true;
    if (words[pos++] !== "AND") return false;
  }
}

export function validRecordSchema(schema: RecordSchema, privateData: boolean) {
  if (
    typeof privateData !== "boolean" ||
    !only(schema, ["version", "kv", "tables", "queries"]) ||
    !version(schema.version) ||
    !optional(schema.kv) ||
    (schema.tables !== undefined && !object(schema.tables)) ||
    (schema.queries !== undefined && !object(schema.queries))
  )
    return false;
  const tables = Object.entries(schema.tables ?? {});
  const queries = Object.entries(schema.queries ?? {});
  if ((!schema.kv && !tables.length) || tables.length > 24 || queries.length > 32) return false;
  for (const [id, table] of tables) {
    if (
      !name(id) ||
      !only(table, ["mode", "permission", "columns", "overwrite"]) ||
      !optional(table.overwrite) ||
      (table.columns !== undefined && !object(table.columns))
    )
      return false;
    const { mode = "strict", permission = "own" } = table;
    const columns = Object.entries(table.columns ?? {});
    if (
      !["strict", "mixed", "free"].includes(mode) ||
      !["own", "members", "readOnly", "admin"].includes(permission) ||
      columns.length > 48 ||
      (mode !== "free" && !columns.length)
    )
      return false;
    for (const [key, col] of columns) {
      if (
        !name(key) ||
        !only(col, ["type", "required"]) ||
        !optional(col.required) ||
        !["text", "boolean", "integer", "number", "uuid", "json"].includes(col.type) ||
        (mode === "strict" && col.type === "json")
      )
        return false;
    }
    if (mode === "mixed" && !columns.some(([, col]) => col.type === "json")) return false;
  }
  return queries.every(
    ([id, q]) =>
      name(id) &&
      only(q, ["version", "sql"]) &&
      version(q.version) &&
      validQuery(q.sql, schema.tables ?? {}),
  );
}

export function validRecordResource(r: Resource) {
  return (
    r.schema === undefined ||
    (r.kind === "database" &&
      r.location === "cloud" &&
      r.encrypted === false &&
      validRecordSchema(r.schema, r.classification === "private"))
  );
}

export function validRecordFunctions(program: Program) {
  return program.actions.every((action) => {
    const spec = action.cloud;
    if (spec === undefined) return true;
    if (!object(spec)) return false;
    if (spec.operation !== "record" && spec.operation !== "merge") return !("elevate" in spec);
    const db = program.resources.find((r) => r.id === spec.resource);
    const layer = program.layers[action.layer];
    if (
      !db ||
      db.access !== "owner" ||
      db.classification !== "ordinary" ||
      !validRecordResource(db) ||
      !db.schema?.tables ||
      typeof spec.table !== "string" ||
      !Object.hasOwn(db.schema.tables, spec.table) ||
      layer?.role !== "cloud" ||
      layer.kind !== "wasm" ||
      action.risk === "low" ||
      action.idempotent !== true
    )
      return false;
    const extra = spec.elevate === undefined ? [] : spec.elevate;
    if (!Array.isArray(extra) || new Set(extra).size !== extra.length) return false;
    const reads = spec.operation === "record" && spec.verb === "read";
    if (
      action.sideEffect !== (reads ? "none" : "write") ||
      !object(action.input) ||
      !object(action.output) ||
      (!reads &&
        (Object.keys(action.output).length !== 2 ||
          action.output.id !== "string" ||
          action.output.revision !== "string"))
    )
      return false;
    if (spec.operation === "merge") {
      const cols = db.schema.tables[spec.table]?.columns;
      return (
        only(spec, ["operation", "resource", "table", "fields", "elevate"]) &&
        extra.every((x) => x === "read" || x === "update") &&
        action.input.id === "string" &&
        action.input.revision === "string" &&
        Array.isArray(spec.fields) &&
        spec.fields.length > 0 &&
        spec.fields.length <= 16 &&
        new Set(spec.fields).size === spec.fields.length &&
        spec.fields.every(
          (key) =>
            typeof key === "string" &&
            !!cols &&
            Object.hasOwn(cols, key) &&
            cols[key]?.type !== "json",
        )
      );
    }
    return (
      only(spec, ["operation", "resource", "table", "verb", "elevate"]) &&
      ["read", "create", "update", "delete"].includes(spec.verb) &&
      extra.every((x) => x === spec.verb) &&
      Array.isArray(action.audience) &&
      action.audience.length === 1 &&
      action.audience[0] === "ui" &&
      (spec.verb === "create" ||
        (action.input.id === "string" && (reads || action.input.revision === "string")))
    );
  });
}
