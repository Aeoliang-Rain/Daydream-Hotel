import { z } from "zod";
import { AuthorBadgeSchema } from "./auth.js";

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
const token = z.string().min(1).max(256);
export const GuestThemeSchema = z
  .object({
    mode: ThemeModeSchema,
    tokens: z
      .object({
        colorNeutralBackground1: token,
        colorNeutralForeground1: token,
        colorBrandBackground: token,
        colorBrandForeground1: token,
        colorNeutralStroke1: token,
        fontFamilyBase: token,
        fontSizeBase300: token,
        borderRadiusMedium: token,
        shadow4: token,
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
  .regex(/^[a-zA-Z0-9_:.-]+$/, "key 仅支持字母、数字、冒号、点、下划线与连字符");

export const MAX_JSONB_BYTES = 256 * 1024; // 256KB

export const KvScopeSchema = z.enum(["user", "app"]);
export type KvScope = z.infer<typeof KvScopeSchema>;

export const KvValueDtoSchema = z.object({
  value: z.unknown().nullable(),
  version: z.number().int().min(0),
  updatedAt: z.string().optional(),
});
export type KvValueDto = z.infer<typeof KvValueDtoSchema>;

export const KvPutRequestSchema = z.object({
  scope: KvScopeSchema.default("user"),
  value: z.unknown(),
  expectedVersion: z.number().int().min(0).optional(),
});
export type KvPutRequest = z.infer<typeof KvPutRequestSchema>;

export const CollectionOrderSchema = z.enum(["desc", "asc"]);
export type CollectionOrder = z.infer<typeof CollectionOrderSchema>;

export const CollectionAccessPolicySchema = z.enum(["members", "owner_only"]);
export type CollectionAccessPolicy = z.infer<typeof CollectionAccessPolicySchema>;

export const CollectionQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(200).default(50),
  cursor: z.string().optional(),
  order: CollectionOrderSchema.default("desc"),
  filter: z.string().optional(),
  mineOnly: z
    .union([z.boolean(), z.enum(["true", "false"])])
    .optional()
    .transform((val) => val === true || val === "true"),
});
export type CollectionQuery = z.infer<typeof CollectionQuerySchema>;

export const CollectionCreateRequestSchema = z.object({
  data: z.record(z.unknown()),
});
export type CollectionCreateRequest = z.infer<typeof CollectionCreateRequestSchema>;

export const CollectionPatchModeSchema = z.enum(["shallow_merge", "replace"]);
export type CollectionPatchMode = z.infer<typeof CollectionPatchModeSchema>;

export const CollectionPatchRequestSchema = z.object({
  patch: z.record(z.unknown()),
  mode: CollectionPatchModeSchema.default("shallow_merge"),
  expectedVersion: z.number().int().min(1).optional(),
});
export type CollectionPatchRequest = z.infer<typeof CollectionPatchRequestSchema>;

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
