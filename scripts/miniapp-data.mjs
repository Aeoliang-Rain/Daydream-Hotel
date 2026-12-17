// Offline conversion of a deliberately narrow exchange format. No credentials or server URL.
import { createHash } from "node:crypto";
import { readFileSync, statSync, writeFileSync } from "node:fs";
import { extname } from "node:path";
import { transform } from "../apps/api/dist/modules/miniapps/transform.js";
import {
  DataImportSchema,
  ManagedDataSchema,
  canonicalJcs,
  parseWireJson,
} from "../packages/contracts/dist/index.js";

function check(ok) {
  if (!ok) throw Error("INVALID_SOURCE");
}
function text(file, max = 1048576) {
  const stat = statSync(file);
  check(stat.isFile() && stat.size <= max);
  return new TextDecoder("utf-8", { fatal: true }).decode(readFileSync(file));
}
function record([entity, key, sourceVersion, sourceOwner, value]) {
  check(
    typeof sourceVersion === "string" &&
      /^[1-9]\d*$/.test(sourceVersion) &&
      typeof value === "string",
  );
  return {
    entity,
    key,
    sourceVersion: Number(sourceVersion),
    ...(sourceOwner === "" || sourceOwner === null ? {} : { sourceOwner }),
    value: parseWireJson(value),
  };
}
function csv(line) {
  const fields = [];
  const pattern = /(?:^|,)(?:"((?:[^"]|"")*)"|([^",]*))(?=,|$)/y;
  let cursor = 0;
  // First four fields are restricted identifiers. The single-line value is CSV-escaped JSON.
  for (let i = 0; i < 5; i++) {
    pattern.lastIndex = cursor;
    const m = pattern.exec(line);
    check(m && pattern.lastIndex > cursor);
    fields.push(m[1] === undefined ? m[2] : m[1].replaceAll('""', '"'));
    cursor = pattern.lastIndex;
  }
  check(cursor === line.length);
  return record(fields);
}
async function rows(file) {
  if (extname(file) === ".sqlite") {
    check(statSync(file).isFile() && statSync(file).size <= 16777216);
    const { DatabaseSync } = await import("node:sqlite");
    const db = new DatabaseSync(file, { readOnly: true, allowExtension: false });
    try {
      db.exec("pragma trusted_schema=off; pragma query_only=on");
      check(
        db
          .prepare(
            "select 1 from pragma_table_list where schema='main' and name='daydream_export' and type='table'",
          )
          .get(),
      );
      const result = db.prepare(
        "select entity,key,cast(sourceVersion as text) as version,sourceOwner,value from main.daydream_export limit 1001",
      );
      result.setReturnArrays(true);
      return result.all().map(record);
    } finally {
      db.close();
    }
  }
  const lines = text(file).split(/\r?\n/);
  if (lines.at(-1) === "") lines.pop();
  if (extname(file) === ".jsonl") return lines.map((line) => parseWireJson(line));
  check(extname(file) === ".csv" && lines.shift() === "entity,key,sourceVersion,sourceOwner,value");
  return lines.map(csv);
}
const [cmd, schema, path, out, mode = "bootstrap", version = "1"] = process.argv.slice(2);
try {
  const target = ManagedDataSchema.parse(parseWireJson(text(schema, 65536)));
  const { sourceNamespace, schemaVersion, versions } = target;
  if (cmd === "inspect") {
    console.log(
      JSON.stringify({
        sourceNamespace,
        schemaVersion,
        history: versions.map((v) => ({
          version: v.version,
          step: v.step?.id,
          entities: v.entities.map((e) => e.name),
        })),
      }),
    );
  } else {
    check(cmd === "pack" || cmd === "check");
    const source =
      cmd === "pack"
        ? {
            format: 1,
            sourceNamespace,
            schemaVersion: Number(version),
            mode,
            rows: await rows(path),
          }
        : parseWireJson(text(path));
    const data = DataImportSchema.parse(source);
    const bytes = canonicalJcs(data);
    check(
      data.sourceNamespace === sourceNamespace &&
        data.schemaVersion <= schemaVersion &&
        Buffer.byteLength(bytes) <= 220 * 1024,
    );
    // Synthetic local owners are never exported. Only verified server bindings can authorize import.
    const owners = new Map(
      data.rows.flatMap((r) => (r.sourceOwner ? [[r.sourceOwner, r.sourceOwner]] : [])),
    );
    const report =
      data.mode === "bootstrap"
        ? transform(null, target, [], data, owners, 1000).report
        : { mode: data.mode, sourceRows: data.rows.length, requiresServerPreview: true };
    if (cmd === "pack") writeFileSync(out, bytes, { flag: "wx", mode: 0o600 });
    console.log(
      JSON.stringify({ report, sha256: createHash("sha256").update(bytes).digest("hex") }),
    );
  }
} catch {
  console.error(
    "Expected inspect CONTRACT, pack CONTRACT SOURCE OUTPUT [MODE VERSION], or check CONTRACT PACKAGE. Check schema, UTF-8 input, size, and output path.",
  );
  process.exitCode = 1;
}
