import { z } from "zod";

const MiB = 1 << 20;
// Keys are a wire contract. Each tuple holds default, minimum and implementation ceiling.
export const limitCatalog = {
  maxUploadBytes: [15 * MiB, 1, 25 * MiB],
  maxRequestBytes: [26 * MiB, 1, 64 * MiB],
  maxMessageBytes: [26 * MiB, 1, 64 * MiB],
  maxResponseBytes: [56 * MiB, 1, 64 * MiB],
  maxNetRequestBytes: [MiB, 1, MiB],
  maxNetResponseBytes: [8 * MiB, 1, 8 * MiB],
  maxNetTimeoutMs: [15000, 100, 15000],
  maxNetConcurrency: [4, 1, 4],
  maxNetRatePerMin: [60, 1, 60],
  maxCommandTimeoutMs: [30000, 100, 30000],
  maxConcurrentCommands: [2, 1, 2],
  maxKvBytes: [262144, 1, 262144],
  maxCollectionRecords: [10000, 1, 1000000],
  maxFilterBytes: [8192, 1, 8192],
  maxFilterKeys: [16, 1, 16],
  maxFilterInItems: [50, 1, 50],
  maxCursorLength: [2048, 128, 2048],
  maxVaultKeys: [1000, 1, 1000],
  maxVaultEntryBytes: [4 * MiB, 1, 4 * MiB],
  maxVaultTotalBytes: [64 * MiB, 1, 64 * MiB],
  maxCommandStdinBytes: [4 * MiB, 1, 4 * MiB],
  maxCommandOutputBytes: [8 * MiB, 1, 8 * MiB],
  maxWasmPages: [1024, 1, 1024],
  maxHandles: [32, 1, 32],
  maxHandleBytes: [64 * MiB, 1, 64 * MiB],
} as const;
export type LimitKey = keyof typeof limitCatalog;
export type EffectiveLimits = Record<LimitKey, number>;
export const limitKeys = Object.freeze(Object.keys(limitCatalog) as LimitKey[]);
export const defaultLimits = Object.freeze(
  Object.fromEntries(limitKeys.map((k) => [k, limitCatalog[k][0]])) as EffectiveLimits,
);
export const EffectiveLimitsSchema = z
  .object(
    Object.fromEntries(
      limitKeys.map((k) => [k, z.number().int().min(limitCatalog[k][1]).max(limitCatalog[k][2])]),
    ) as Record<LimitKey, z.ZodNumber>,
  )
  .strict();
export const LimitOverridesSchema = EffectiveLimitsSchema.partial();
const requested = LimitOverridesSchema.refine((o) => Object.keys(o).length > 0);
export const LimitRequirementsSchema = z
  .object({
    limits: z
      .object({
        requiredMin: requested.optional(),
        preferredMin: requested.optional(),
        selfMax: requested.optional(),
      })
      .strict()
      .refine(
        (o) =>
          Object.keys(o).length > 0 &&
          limitKeys.every((k) => {
            const min = o.requiredMin?.[k] ?? 0;
            const preferred = o.preferredMin?.[k] ?? min;
            return min <= preferred && preferred <= (o.selfMax?.[k] ?? Number.POSITIVE_INFINITY);
          }),
        "限额声明为空或上下限矛盾",
      ),
  })
  .strict();
export type LimitRequirements = z.infer<typeof LimitRequirementsSchema>;
export function compatibleRequirements(sdk: string, requirements?: LimitRequirements) {
  return !requirements || /^\^?3\.[1-9]\d*\.\d+$/.test(sdk);
}
export function resolveLimits(
  overrides: Partial<EffectiveLimits> = {},
  requirements?: LimitRequirements,
) {
  const values = { ...defaultLimits, ...LimitOverridesSchema.parse(overrides) };
  const wanted = requirements?.limits;
  const unavailable: LimitKey[] = [];
  const degraded: LimitKey[] = [];
  for (const k of limitKeys)
    values[k] = Math.min(values[k], wanted?.selfMax?.[k] ?? Number.POSITIVE_INFINITY);
  values.maxVaultEntryBytes = Math.min(values.maxVaultEntryBytes, values.maxVaultTotalBytes);
  for (const k of limitKeys) {
    if (values[k] < (wanted?.requiredMin?.[k] ?? 0)) unavailable.push(k);
    if (values[k] < (wanted?.preferredMin?.[k] ?? 0)) degraded.push(k);
  }
  return { values: Object.freeze(values), unavailable, degraded };
}
