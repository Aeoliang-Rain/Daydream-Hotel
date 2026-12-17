import { z } from "zod";

const name = z
  .string()
  .regex(/^[A-Za-z][A-Za-z0-9_]{0,47}$/)
  .refine((s) => !Object.hasOwn(Object.prototype, s) && s !== "prototype");
const key = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,95}$/);
const version = z.number().int().positive().safe();
const scalar = z.union([
  z
    .string()
    .max(4096)
    .refine((v) => !/[\uD800-\uDFFF]/u.test(v) && !v.includes("\0")),
  z.number().int().safe(),
  z.boolean(),
  z.null(),
]);
export const BusinessValue = z
  .record(name, scalar)
  .refine(
    (v) =>
      Object.keys(v).length <= 32 && new TextEncoder().encode(JSON.stringify(v)).length <= 8192,
  );
const fields = z
  .record(name, z.string().regex(/^(?:string|integer|boolean|ref:[A-Za-z][A-Za-z0-9_]{0,47})\??$/))
  .refine((f) => Object.keys(f).length > 0 && Object.keys(f).length <= 32);
const entity = z.object({ name, access: z.enum(["dataset", "private"]), fields }).strict();
const operation = z.discriminatedUnion("op", [
  z.object({ op: z.literal("rename"), target: name, field: name, into: name }).strict(),
  z.object({ op: z.literal("default"), target: name, field: name, value: scalar }).strict(),
  z
    .object({
      op: z.literal("mapBoolean"),
      target: name,
      field: name,
      into: name,
      mapping: z.object({ true: scalar, false: scalar }).strict(),
    })
    .strict(),
  z
    .object({
      op: z.literal("dropAfterMatch"),
      target: name,
      field: name,
      check: name,
      mapping: z.object({ true: scalar, false: scalar }).strict(),
    })
    .strict(),
]);
const schema = z
  .object({
    version,
    entities: z.array(entity).min(1).max(16),
    step: z
      .object({ id: name, from: version, operations: z.array(operation).min(1).max(16) })
      .strict()
      .optional(),
  })
  .strict();
export const ManagedDataSchema = z
  .object({
    format: z.literal(1),
    sourceNamespace: key,
    schemaVersion: version,
    versions: z.array(schema).min(1).max(16),
  })
  .strict()
  .refine((v) => {
    const steps = new Set<string>();
    if (
      v.schemaVersion !== v.versions.length ||
      new TextEncoder().encode(JSON.stringify(v)).length > 16384
    )
      return false;
    return v.versions.every(({ version: n, entities, step }, i) => {
      if (n !== i + 1 || new Set(entities.map((e) => e.name)).size !== entities.length)
        return false;
      for (const e of entities)
        for (const type of Object.values(e.fields)) {
          if (
            type.startsWith("ref:") &&
            !entities.some(
              (x) => x.name === type.slice(4).replace(/\?$/, "") && x.access === "dataset",
            )
          )
            return false;
        }
      if (!i) return !step;
      if (!step || step.from !== i || steps.has(step.id)) return false;
      steps.add(step.id);
      return (
        v.versions[i - 1]?.entities.every((prev) =>
          entities.some((e) => e.name === prev.name && e.access === prev.access),
        ) && step.operations.every((op) => entities.some((e) => e.name === op.target))
      );
    });
  });
export type ManagedData = z.infer<typeof ManagedDataSchema>;
export const DataRowInput = z
  .object({
    entity: name,
    key,
    sourceVersion: version,
    sourceOwner: key.optional(),
    value: BusinessValue,
  })
  .strict();
export const DataImportSchema = z
  .object({
    format: z.literal(1),
    sourceNamespace: key,
    schemaVersion: version,
    mode: z.enum(["bootstrap", "insert", "merge", "retire", "upgrade"]),
    rows: z.array(DataRowInput).max(1000),
  })
  .strict();
export type DataImport = z.infer<typeof DataImportSchema>;
export type BusinessRow = {
  id: string;
  entity: string;
  key: string;
  sourceVersion: number;
  owner: string | null;
  value: z.infer<typeof BusinessValue>;
  retired: boolean;
  revision: number;
};
export const DataListArgs = z
  .object({
    entity: name,
    after: key.optional(),
    epoch: version.optional(),
    limit: z.number().int().min(1).max(24).optional(),
  })
  .strict();
export const DataPutArgs = z
  .object({
    entity: name,
    key,
    value: BusinessValue,
    epoch: version,
    expectedRevision: z.number().int().nonnegative().safe(),
  })
  .strict();
export const DataItem = z
  .object({ id: z.string().uuid(), key, revision: version, value: BusinessValue })
  .strict();
export const DataPage = z
  .object({
    epoch: version,
    schemaVersion: version,
    items: z.array(DataItem).max(24),
    more: z.boolean(),
  })
  .strict();
export type DataPageResult = z.infer<typeof DataPage>;
export type DataWrite = z.infer<typeof DataPutArgs>;
export type DataQuery = z.infer<typeof DataListArgs>;
