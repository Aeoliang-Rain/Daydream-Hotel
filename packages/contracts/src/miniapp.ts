import { z } from "zod";
import { AuthorBadgeSchema } from "./auth.js";
import { CommandsPermissionsSchema } from "./commands.js";
import { NetPermissionsSchema } from "./egress.js";

export const MINIAPP_ACCENT_PRESETS = [
  "amber",
  "emerald",
  "indigo",
  "rose",
  "cyan",
  "slate",
] as const;

export const MiniAppAccentPresetSchema = z.enum(MINIAPP_ACCENT_PRESETS);
export type MiniAppAccentPreset = z.infer<typeof MiniAppAccentPresetSchema>;

export interface AccentPresetColorPair {
  fgLight: string;
  bgLight: string;
  fgDark: string;
  bgDark: string;
}

// Resolve all palette values inside the nearest FluentProvider, including portals.
const accent = (palette: string, level = 1): AccentPresetColorPair => {
  const fg = `var(--colorPalette${palette}Foreground${level})`;
  const bg = `var(--colorPalette${palette}Background${level})`;
  return { fgLight: fg, fgDark: fg, bgLight: bg, bgDark: bg };
};
export const ACCENT_PRESET_TOKENS: Record<MiniAppAccentPreset, AccentPresetColorPair> = {
  amber: accent("DarkOrange"),
  emerald: accent("Green"),
  indigo: accent("Purple", 2),
  rose: accent("Red"),
  cyan: accent("Teal", 2),
  slate: accent("Steel", 2),
};
export const ThemeModeSchema = z.enum(["light", "dark", "highContrast"]);
export type ThemeMode = z.infer<typeof ThemeModeSchema>;
const themeToken = z.string().min(1).max(256);
export const GuestThemeSchema = z
  .object({
    mode: ThemeModeSchema,
    tokens: z
      .object({
        colorNeutralBackground1: themeToken,
        colorNeutralForeground1: themeToken,
        colorBrandBackground: themeToken,
        colorBrandForeground1: themeToken,
        colorNeutralStroke1: themeToken,
        fontFamilyBase: themeToken,
        fontSizeBase300: themeToken,
        borderRadiusMedium: themeToken,
        shadow4: themeToken,
      })
      .strict(),
  })
  .strict();
export type GuestTheme = z.infer<typeof GuestThemeSchema>;

export interface MiniAppIconProps {
  size?: number;
  className?: string;
}

export const MiniAppDisplayModeSchema = z.enum(["standard", "immersive"]);
export type MiniAppDisplayMode = z.infer<typeof MiniAppDisplayModeSchema>;

export const AppSlugSchema = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/, "appSlug 仅支持小写字母、数字与短横线");

export const CollectionNameSchema = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[a-zA-Z0-9_-]+$/, "collection 仅支持字母、数字、下划线与连字符");

export const KvKeySchema = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[a-zA-Z0-9_:.-]+$/, "key 仅支持字母、数字、冒号、点、下划线与连字符")
  .refine((k) => k !== "." && k !== "..", "key 不能为 . 或 ..");

export const MAX_JSONB_BYTES = 256 * 1024; // 256KB

export const KvScopeSchema = z.enum(["user", "shared", "app"]);
export type KvScope = z.infer<typeof KvScopeSchema>;

export const KvValueDtoSchema = z.object({
  value: z.unknown().nullable(),
  version: z.number().int().min(0),
  updatedAt: z.string().optional(),
});
export type KvValueDto = z.infer<typeof KvValueDtoSchema>;

export const KvListItemSchema = z.object({
  key: KvKeySchema,
  value: z.unknown().nullable().optional(),
  version: z.number().int().min(0),
  updatedAt: z.string().optional(),
});
export type KvListItem = z.infer<typeof KvListItemSchema>;

export const KvListQuerySchema = z
  .object({
    scope: KvScopeSchema.default("user"),
    prefix: z.string().max(128).optional(),
    limit: z.coerce.number().int().min(1).max(100).default(50),
    cursor: z.string().max(2048).optional(),
  })
  .strict();
export type KvListQuery = z.infer<typeof KvListQuerySchema>;

export const KvPutRequestSchema = z
  .object({
    scope: KvScopeSchema.default("user"),
    value: z.unknown(),
    expectedVersion: z.number().int().min(0).optional(),
    ifAbsent: z.boolean().optional(),
  })
  .strict()
  .refine(
    (req) =>
      !(req.ifAbsent === true && req.expectedVersion !== undefined && req.expectedVersion !== 0),
    { message: "ifAbsent 不能与 expectedVersion 同时使用", path: ["expectedVersion"] },
  );
export type KvPutRequest = z.infer<typeof KvPutRequestSchema>;

export const CollectionOrderSchema = z.enum(["desc", "asc"]);
export type CollectionOrder = z.infer<typeof CollectionOrderSchema>;

export const CollectionAccessPolicySchema = z.enum(["private", "members_read", "members_write"]);
export type CollectionAccessPolicy = z.infer<typeof CollectionAccessPolicySchema>;

export const CollectionSortTypeSchema = z.enum(["string", "number"]);
export type CollectionSortType = z.infer<typeof CollectionSortTypeSchema>;

export const CollectionOrderBySchema = z.union([
  z.enum(["createdAt", "updatedAt"]),
  z
    .string()
    .regex(
      /^data\.[A-Za-z_][A-Za-z0-9_]{0,63}(?:\.[A-Za-z_][A-Za-z0-9_]{0,63}){0,2}$/,
      "orderBy 字段格式非法",
    ),
]);
export type CollectionOrderBy = z.infer<typeof CollectionOrderBySchema>;

export const CollectionQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(200).default(50),
  cursor: z.string().optional(),
  order: CollectionOrderSchema.default("desc"),
  orderBy: CollectionOrderBySchema.default("createdAt"),
  sortType: CollectionSortTypeSchema.default("string"),
  filter: z.string().optional(),
  mineOnly: z
    .union([z.boolean(), z.enum(["true", "false"])])
    .optional()
    .transform((val) => val === true || val === "true"),
});
export type CollectionQuery = z.infer<typeof CollectionQuerySchema>;

const IdempotencyKeySchema = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[A-Za-z0-9_.:-]+$/);

export const CollectionCreateRequestSchema = z
  .object({
    data: z.record(z.unknown()),
    access: CollectionAccessPolicySchema.default("members_read"),
    idempotencyKey: IdempotencyKeySchema.optional(),
  })
  .strict();
export type CollectionCreateRequest = z.infer<typeof CollectionCreateRequestSchema>;

export const CollectionPatchModeSchema = z.enum(["shallow_merge", "replace"]);
export type CollectionPatchMode = z.infer<typeof CollectionPatchModeSchema>;

export const CollectionPatchRequestSchema = z
  .object({
    patch: z.record(z.unknown()).optional(),
    mode: CollectionPatchModeSchema.default("shallow_merge"),
    access: CollectionAccessPolicySchema.optional(),
    expectedVersion: z.number().int().min(1).optional(),
  })
  .strict()
  .refine((value) => value.patch !== undefined || value.access !== undefined, {
    message: "patch 与 access 至少提供一项",
  });
export type CollectionPatchRequest = z.infer<typeof CollectionPatchRequestSchema>;

export const CollectionBatchCreateSchema = z
  .object({
    op: z.literal("create"),
    data: z.record(z.unknown()),
    access: CollectionAccessPolicySchema.default("members_read"),
    idempotencyKey: IdempotencyKeySchema.optional(),
  })
  .strict();
export const CollectionBatchUpdateSchema = z
  .object({
    op: z.literal("update"),
    id: z.string().uuid(),
    patch: z.record(z.unknown()).optional(),
    mode: CollectionPatchModeSchema.default("shallow_merge"),
    access: CollectionAccessPolicySchema.optional(),
    expectedVersion: z.number().int().min(1).optional(),
  })
  .strict();
export const CollectionBatchDeleteSchema = z
  .object({
    op: z.literal("delete"),
    id: z.string().uuid(),
    expectedVersion: z.number().int().min(1).optional(),
  })
  .strict();
export const CollectionBatchOperationSchema = z.discriminatedUnion("op", [
  CollectionBatchCreateSchema,
  CollectionBatchUpdateSchema,
  CollectionBatchDeleteSchema,
]);
export type CollectionBatchOperation = z.infer<typeof CollectionBatchOperationSchema>;
export const CollectionBatchRequestSchema = z
  .object({
    operations: z.array(CollectionBatchOperationSchema).min(1).max(50),
  })
  .strict()
  .superRefine((request, ctx) => {
    request.operations.forEach((operation, index) => {
      if (
        operation.op === "update" &&
        operation.patch === undefined &&
        operation.access === undefined
      ) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: "update 操作必须提供 patch 或 access",
          path: ["operations", index],
        });
      }
    });
  });
export type CollectionBatchRequest = z.infer<typeof CollectionBatchRequestSchema>;

export const CollectionEventSchema = z
  .object({
    type: z.enum(["created", "updated", "deleted"]),
    recordId: z.string().uuid(),
    version: z.number().int().min(1),
    updatedAt: z.string().datetime(),
  })
  .strict();
export type CollectionEvent = z.infer<typeof CollectionEventSchema>;

export const SdkRangeSchema = z
  .string()
  .regex(/^(?:>=2\.0\.0 <3\.0\.0|\^2\.\d+\.\d+|2\.\d+\.\d+)$/);
export type SdkRange = z.infer<typeof SdkRangeSchema>;

export function isSdkVersionCompatible(hostVersion: string, range: string): boolean {
  if (!SdkRangeSchema.safeParse(range).success) return false;
  const host = /^(\d+)\.(\d+)\.(\d+)(?:\+[0-9A-Za-z.-]+)?$/.exec(hostVersion);
  if (!host) return false;
  const major = Number(host[1]);
  const minor = Number(host[2]);
  const patch = Number(host[3]);
  if (major !== 2) return false;
  if (range === ">=2.0.0 <3.0.0") return true;
  if (range.startsWith("^")) {
    const match = /^\^2\.(\d+)\.(\d+)$/.exec(range)!;
    const requiredMinor = Number(match[1]);
    const requiredPatch = Number(match[2]);
    return minor > requiredMinor || (minor === requiredMinor && patch >= requiredPatch);
  }
  const match = /^2\.(\d+)\.(\d+)$/.exec(range)!;
  return minor === Number(match[1]) && patch === Number(match[2]);
}

export const CollectionRecordDtoSchema = z.object({
  id: z.string().uuid(),
  appSlug: z.string(),
  collection: z.string(),
  data: z.record(z.unknown()),
  accessPolicy: CollectionAccessPolicySchema,
  createdBy: AuthorBadgeSchema,
  updatedBy: AuthorBadgeSchema.optional(),
  version: z.number().int().min(1),
  createdAt: z.string(),
  updatedAt: z.string(),
});
export type CollectionRecordDto = z.infer<typeof CollectionRecordDtoSchema>;

export const FavoriteToggleRequestSchema = z.object({
  pinned: z.boolean(),
  sortOrder: z.number().int().optional(),
});
export type FavoriteToggleRequest = z.infer<typeof FavoriteToggleRequestSchema>;

export const AppLobbySocialSummarySchema = z.object({
  commentCount: z.number().int().min(0),
  reactions: z.object({
    counts: z.object({
      flame: z.number().int().min(0),
      sparkles: z.number().int().min(0),
      thumb_up: z.number().int().min(0),
      heart: z.number().int().min(0),
    }),
    viewerReacted: z.array(z.enum(["flame", "sparkles", "thumb_up", "heart"])),
  }),
});
export type AppLobbySocialSummary = z.infer<typeof AppLobbySocialSummarySchema>;

export const LobbyMetaDtoSchema = z.object({
  favorites: z.array(z.string()),
  apps: z.record(AppLobbySocialSummarySchema),
});
export type LobbyMetaDto = z.infer<typeof LobbyMetaDtoSchema>;

export const SANDBOX_PARTITION_KEY_REGEX = /^sbx-[0-9a-f]{32}$/;
export const isSandboxStorageSlug = (s: string) => s.startsWith("sbx-");
export const PluginAppSlugSchema = AppSlugSchema.refine(
  (s) => s !== "shell" && !isSandboxStorageSlug(s),
);
const displayText = (limit: number) =>
  z
    .string()
    .trim()
    .min(1)
    .max(limit)
    .regex(
      /^(?![\s\S]*(?:\p{Extended_Pictographic}|\p{Regional_Indicator}|\p{Emoji_Modifier}|\u20E3|\uFE0F))/u,
      "展示文字不能包含 Emoji",
    );
export const FilePermissionsSchema = z
  .object({
    upload: z.boolean().optional(),
    pick: z.boolean().optional(),
  })
  .strict();
export type FilePermissions = z.infer<typeof FilePermissionsSchema>;

export const SocialPermissionsSchema = z
  .object({
    shareCard: z.boolean().optional(),
    announce: z.boolean().optional(),
  })
  .strict();
export type SocialPermissions = z.infer<typeof SocialPermissionsSchema>;

export const MiniAppPermissionsSchema = z
  .object({
    members: z.boolean().optional(),
    kv: z.boolean().optional(),
    collections: z.boolean().optional(),
    files: z.union([z.boolean(), FilePermissionsSchema]).optional(),
    social: z.union([z.boolean(), SocialPermissionsSchema]).optional(),
    clipboard: z.boolean().optional(),
    externalLinks: z.boolean().optional(),
    net: NetPermissionsSchema.optional(),
    commands: CommandsPermissionsSchema.optional(),
  })
  .strict();
export type MiniAppPermissions = z.infer<typeof MiniAppPermissionsSchema>;

export interface DerivedCapabilities {
  required: string[];
  optional: string[];
}

export function deriveCapabilities(permissions: MiniAppPermissions): DerivedCapabilities {
  const required: string[] = [];
  const add = (token: string) => {
    if (!required.includes(token)) required.push(token);
  };
  if (permissions.members) add("members");
  if (permissions.kv) add("kv.storage");
  if (permissions.collections) add("collections");
  const files = permissions.files;
  if (files) {
    if (files === true) {
      add("files.upload");
      add("files.pick");
    } else {
      if (files.upload) add("files.upload");
      if (files.pick) add("files.pick");
    }
  }
  const social = permissions.social;
  if (social) {
    if (social === true) {
      add("social.share");
      add("social.announce");
    } else {
      if (social.shareCard) add("social.share");
      if (social.announce) add("social.announce");
    }
  }
  if (permissions.clipboard) add("clipboard.write");
  if (permissions.externalLinks) add("external.links");
  if (permissions.net) add("net.egress");
  const commands = permissions.commands;
  if (commands) {
    add("compute.commands");
    add("wasi.compute");
    if (commands.some((command) => command.args.some((arg) => arg.type === "file")))
      add("wasi.vfs");
  }
  return { required, optional: [] };
}

export const MiniAppPluginManifestSchema = z
  .object({
    slug: PluginAppSlugSchema,
    roomCode: displayText(16)
      .toUpperCase()
      .regex(/^[A-Z0-9]+(?:-[A-Z0-9]+)*$/),
    name: displayText(64),
    description: displayText(300),
    category: displayText(32),
    author: displayText(64),
    accentPreset: MiniAppAccentPresetSchema,
    displayMode: MiniAppDisplayModeSchema.default("standard"),
    sdk: SdkRangeSchema.default(">=2.0.0 <3.0.0"),
    permissions: MiniAppPermissionsSchema.default({}),
    wasiVersion: z.enum(["none", "0.2", "preview1"]).default("none"),
    version: z
      .string()
      .max(64)
      .regex(/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/),
    icon: z.enum([
      "Receipt",
      "Utensils",
      "Lightbulb",
      "Canvas",
      "Film",
      "Activity",
      "Archive",
      "Book",
      "Box",
      "Calendar",
      "Camera",
      "Cloud",
      "Compass",
      "File",
      "Folder",
      "Gift",
      "Globe",
      "Heart",
      "Home",
      "Map",
      "Music",
      "Palette",
      "Star",
      "Sun",
      "Timer",
    ]),
    iconPaths: z
      .array(
        z
          .string()
          .min(1)
          .max(512)
          .regex(/^[Mm][MmZzLlHhVvCcSsQqTtAa0-9., +\-]+$/),
      )
      .max(6)
      .optional(),
  })
  .strict();
export type MiniAppManifest = z.infer<typeof MiniAppPluginManifestSchema>;
const digest = z.string().regex(/^[0-9a-f]{64}$/);
const wasmAssetPath = /^(?:[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\/)*[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.wasm$/;
export const PluginWasmAssetMetaSchema = z
  .object({
    path: z.string().max(256).regex(wasmAssetPath),
    sha256: digest,
    bytes: z.number().int().min(1).max(4194304),
    wasmMaxPages: z.number().int().min(0).max(1024),
  })
  .strict();
export const PluginWasmAssetBundleSchema = PluginWasmAssetMetaSchema.extend({
  base64: z.string().min(1).max(5592408),
}).strict();
const uniqueWasmAssets = (assets: readonly { path: string; bytes: number }[]) =>
  new Set(assets.map((asset) => asset.path)).size === assets.length &&
  assets.reduce((total, asset) => total + asset.bytes, 0) <= 4194304;
const wasmAssetMetaList = z.array(PluginWasmAssetMetaSchema).max(8).refine(uniqueWasmAssets);
const wasmAssetBundleList = z.array(PluginWasmAssetBundleSchema).max(8).refine(uniqueWasmAssets);
const hashes = {
  bundleSha256: digest,
  manifestSha256: digest,
  entrySha256: digest,
  entryBytes: z.number().int().min(1).max(524288),
  cssSha256: digest,
  cssBytes: z.number().int().min(0).max(262144),
};
export const PluginRegistryItemSchema = MiniAppPluginManifestSchema.extend({
  ...hashes,
  wasmAssets: wasmAssetMetaList.optional(),
  releaseDir: z
    .string()
    .max(90)
    .regex(/^[a-z0-9]+(?:-[a-z0-9]+)*--[0-9a-f]{24}$/),
});
export const PluginRegistryDtoSchema = z
  .object({
    apiVersion: z.literal(1),
    generatedAt: z.string().datetime(),
    registryContentSha256: digest,
    plugins: z.array(PluginRegistryItemSchema).max(64),
  })
  .strict();
export const PluginBundleDtoSchema = z
  .object({
    apiVersion: z.literal(1),
    slug: PluginAppSlugSchema,
    version: MiniAppPluginManifestSchema.shape.version,
    ...hashes,
    wasmAssets: wasmAssetBundleList.optional(),
    code: z.string().min(1).max(524288),
    css: z.string().max(262144),
  })
  .strict();
export type PluginRegistryDto = z.infer<typeof PluginRegistryDtoSchema>;
export type PluginRegistryItem = z.infer<typeof PluginRegistryItemSchema>;
export type PluginBundleDto = z.infer<typeof PluginBundleDtoSchema>;
const key = z.string().regex(SANDBOX_PARTITION_KEY_REGEX);
const generation = z.number().int().min(1).max(2147483647);
export const SandboxPartitionDtoSchema = z
  .object({
    targetSlug: PluginAppSlugSchema,
    partitionKey: key,
    generation,
    pendingDeletes: z.number().int().nonnegative(),
  })
  .strict();
export type SandboxPartitionDto = z.infer<typeof SandboxPartitionDtoSchema>;
export const SandboxClearRequestQuerySchema = z
  .object({
    expectedGeneration: z
      .string()
      .regex(/^[1-9][0-9]{0,9}$/)
      .transform(Number)
      .pipe(generation),
    opId: z.string().uuid().toLowerCase(),
  })
  .strict();
export const SandboxClearResultDtoSchema = z
  .object({
    cleared: z.literal(true),
    targetSlug: PluginAppSlugSchema,
    partitionKey: key.nullable(),
    generation: z.number().int().min(0).max(2147483647),
    deletedFileIds: z.array(z.string().uuid()).max(2048),
  })
  .strict();
export type SandboxClearResultDto = z.infer<typeof SandboxClearResultDtoSchema>;

export const PACKAGE_BUDGETS = Object.freeze({
  MAX_JS_SINGLE_BYTES: 786432,
  MAX_JS_TOTAL_BYTES: 786432,
  MAX_CSS_SINGLE_BYTES: 262144,
  MAX_CSS_TOTAL_BYTES: 262144,
  MAX_WASM_TOTAL_BYTES: 4194304,
  MAX_WASM_MEMORY_PAGES: 1024,
  MAX_PACKAGE_COMPRESSED_BYTES: 4194304,
  MAX_PACKAGE_UNCOMPRESSED_BYTES: 8388608,
  MAX_WASI_VFS_WORKING_SET_BYTES: 16777216,
  MAX_TIER1_CATALOG_BYTES: 262144,
  MAX_TIER1_ITEM_BYTES: 2800,
  MAX_TIER2_MANIFEST_BYTES: 65536,
  MAX_SIGNING_SERVICE_REQUEST_BYTES: 524288,
});
const wireSize = (v: unknown) => new TextEncoder().encode(JSON.stringify(v)).length;
const unique = <T>(xs: T[]) => new Set(xs).size === xs.length;
const token = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]*$/);
const label = (n: number) =>
  z
    .string()
    .refine(
      (s) =>
        [...s].length <= n &&
        !/[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}]|\u20e3|\ufe0f/u.test(
          s,
        ),
    );
const common = {
  sourceId: token,
  localAppUuid: z
    .string()
    .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/),
  version: MiniAppPluginManifestSchema.shape.version,
  platforms: z
    .array(z.enum(["web", "pwa", "windows", "android", "ios-pwa"]))
    .nonempty()
    .refine(unique),
  formFactors: z
    .array(z.enum(["desktop", "mobile", "tablet"]))
    .nonempty()
    .refine(unique),
  capabilities: z
    .object({ required: z.array(token), optional: z.array(token) })
    .strict()
    .refine((c) => unique([...c.required, ...c.optional])),
  wasiVersion: z.enum(["none", "0.2", "preview1"]),
  sdkRange: SdkRangeSchema,
};
function matchesRuntime(v: {
  capabilities: { required: string[]; optional: string[] };
  wasiVersion: string;
}) {
  return (
    [...v.capabilities.required, ...v.capabilities.optional].includes("wasi.compute") ===
    (v.wasiVersion !== "none")
  );
}
export const CatalogTier1ItemSchema = z
  .object({
    ...common,
    immutableUpstreamAppId: token,
    slug: PluginAppSlugSchema,
    name: label(64).refine((s) => !!s.trim()),
    summary: label(80).refine((s) => wireSize(s) <= 240),
    iconPaths: z
      .array(z.string().regex(/^[Mm][MmZzLlHhVvCcSsQqTtAa0-9., +\-]+$/))
      .max(4)
      .refine((paths) => wireSize(paths) <= 1536),
    displayMode: MiniAppDisplayModeSchema,
    accentPreset: MiniAppAccentPresetSchema,
    category: label(32),
    packageManifestDigest: digest,
    packageManifestSize: z.number().int().positive().max(65536),
  })
  .strict()
  .refine(matchesRuntime)
  .refine((item) => wireSize(item) <= 2800);
export const CatalogTier1Schema = z
  .object({
    instanceId: token,
    catalogSequence: z.number().int().positive().safe(),
    issuedAt: z.string().datetime(),
    expiresAt: z.string().datetime(),
    kid: token,
    revokedKids: z.array(token).refine(unique),
    items: z.array(CatalogTier1ItemSchema).max(64),
  })
  .strict()
  .refine(
    ({ items, ...header }) =>
      wireSize({ ...header, items: [] }) <= 512 &&
      unique(items.map((i) => i.localAppUuid)) &&
      unique(items.map((i) => i.slug)) &&
      unique(items.map((i) => JSON.stringify([i.sourceId, i.immutableUpstreamAppId]))),
  );
export const PackageTier2Schema = z
  .object({
    ...common,
    instanceId: token,
    kid: token,
    description: label(300),
    permissions: MiniAppPermissionsSchema,
    sourceCommitSha: z
      .string()
      .regex(/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/)
      .optional(),
    assets: z
      .array(
        z
          .object({
            path: z
              .string()
              .max(256)
              .regex(/^(?:[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\/)*[a-zA-Z0-9_-][a-zA-Z0-9_.-]*$/),
            kind: z.enum(["js", "css", "wasm", "asset"]),
            size: z.number().int().positive().max(8388608),
            sha256: digest,
            wasmMaxPages: z.number().int().min(0).max(1024).optional(),
          })
          .strict(),
      )
      .min(1),
  })
  .strict()
  .refine(matchesRuntime)
  .refine(({ assets, wasiVersion, capabilities }) => {
    if (!unique(assets.map((a) => a.path))) return false;
    let js = 0;
    let css = 0;
    let wasm = 0;
    let total = 0;
    let wasmCount = 0;
    for (const a of assets) {
      total += a.size;
      if ((a.kind === "wasm") !== (a.wasmMaxPages !== undefined)) return false;
      if (a.kind === "wasm") {
        wasmCount += 1;
        wasm += a.size;
        if ((a.wasmMaxPages ?? 0) > PACKAGE_BUDGETS.MAX_WASM_MEMORY_PAGES) return false;
      }
      if (a.kind === "js") js += a.size;
      if (a.kind === "css") css += a.size;
      if (a.kind === "asset" && /\.(?:[cm]?js|css|wasm)$/i.test(a.path)) return false;
    }
    return (
      total <= 8388608 &&
      js <= 786432 &&
      css <= 262144 &&
      wasm <= 4194304 &&
      wasmCount <= 8 &&
      wasmCount > 0 === (wasiVersion !== "none") &&
      (!capabilities.optional.includes("wasi.compute") || js > 0)
    );
  })
  .refine(({ permissions, assets }) => {
    const commands = permissions.commands;
    if (!commands) return true;
    for (const command of commands) {
      const asset = assets.find(
        (candidate) => candidate.path === command.module && candidate.kind === "wasm",
      );
      if (!asset || (asset.wasmMaxPages ?? 0) > command.limits.memoryPages) return false;
    }
    return true;
  })
  .refine(({ permissions, capabilities }) => {
    const derived = deriveCapabilities(permissions);
    const declared = new Set([...capabilities.required, ...capabilities.optional]);
    return [...derived.required, ...derived.optional].every((capability) =>
      declared.has(capability),
    );
  })
  .refine((v) => wireSize(v) <= 65536);
export const KeyRotationSchema = z
  .object({
    instanceId: token,
    oldKid: token,
    oldPubKeySha256: digest,
    newKid: token,
    newPubKeyBytes: z.string().regex(/^[A-Za-z0-9+/]{43}=$/),
    issuedAt: z.string().datetime(),
    notBefore: z.string().datetime(),
    expiresAt: z.string().datetime(),
  })
  .strict();

export const ConsentScopeKindSchema = z.enum(["net", "commands"]);
export type ConsentScopeKind = z.infer<typeof ConsentScopeKindSchema>;

export const ConsentDecisionSchema = z.enum(["granted", "revoked"]);
export type ConsentDecision = z.infer<typeof ConsentDecisionSchema>;

export const MiniAppConsentDtoSchema = z
  .object({
    appSlug: AppSlugSchema.optional(),
    scope: ConsentScopeKindSchema.optional(),
    scopeKind: ConsentScopeKindSchema.optional(),
    decision: ConsentDecisionSchema,
    policyHash: digest.optional(),
    updatedAt: z.string().datetime().optional(),
  })
  .passthrough();
export type MiniAppConsentDto = z.infer<typeof MiniAppConsentDtoSchema>;

export const EgressAuditEntrySchema = z
  .object({
    id: z.string().uuid().optional(),
    appSlug: AppSlugSchema.optional(),
    endpointId: z
      .string()
      .regex(/^[a-z][a-z0-9_-]{0,63}$/)
      .optional(),
    origin: z.string().max(261).optional(),
    method: z.enum(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]).optional(),
    path: z.string().max(512).optional(),
    status: z.number().int().min(0).max(999).optional(),
    allowed: z.boolean().optional(),
    requestBytes: z.number().int().min(0).optional(),
    responseBytes: z.number().int().min(0).optional(),
    durationMs: z.number().int().min(0).optional(),
    createdAt: z.string().datetime().optional(),
  })
  .passthrough();
export type EgressAuditEntry = z.infer<typeof EgressAuditEntrySchema>;
