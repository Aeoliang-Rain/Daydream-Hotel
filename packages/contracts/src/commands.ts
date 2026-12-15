import { z } from "zod";
import { canonicalPolicyJcs } from "./egress.js";

const ARG_NAME = /^[a-zA-Z][a-zA-Z0-9_-]{0,31}$/;
const ARG_FLAG = /^--[a-z][a-z0-9-]{0,31}$/;
const COMMAND_ID = /^[a-z][a-z0-9_-]{0,63}$/;
const MODULE_PATH = /^(?:[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\/)*[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.wasm$/;
const ENTRYPOINT = /^[A-Za-z_][A-Za-z0-9_-]{0,63}$/;

export const MAX_COMMAND_ARGS = 16;
export const MAX_COMMAND_FILE_BYTES = 16777216;
export const DEFAULT_COMMAND_FILE_BYTES = 8388608;
export const MAX_COMMAND_TIMEOUT_MS = 30000;
export const MIN_COMMAND_TIMEOUT_MS = 100;
export const DEFAULT_COMMAND_TIMEOUT_MS = 10000;
export const MAX_COMMAND_MEMORY_PAGES = 1024;
export const DEFAULT_COMMAND_MEMORY_PAGES = 256;

const noEmoji = (s: string) =>
  !/[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}]|\u20e3|\ufe0f/u.test(s);

export const CanonicalDecimalStringSchema = z
  .string()
  .regex(/^-?(?:0|[1-9]\d{0,15})(?:\.\d{1,12})?$/)
  .refine(
    (s) =>
      s !== "-0" &&
      !/^-0\.0+$/.test(s) &&
      !(s.includes(".") && s.endsWith("0")) &&
      Number.isFinite(Number(s)),
    "必须为规范十进制字符串",
  );
export type CanonicalDecimalString = z.infer<typeof CanonicalDecimalStringSchema>;

function hasUnsafeNestedQuantifier(pattern: string): boolean {
  const stack: boolean[] = [];
  let inClass = false;
  let escaped = false;
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      continue;
    }
    if (inClass) {
      if (ch === "]") inClass = false;
      continue;
    }
    if (ch === "[") {
      inClass = true;
      continue;
    }
    if (ch === "(") {
      stack.push(false);
      continue;
    }
    if (ch === ")") {
      const hasQuantifier = stack.pop() ?? false;
      const next = pattern[i + 1];
      if (hasQuantifier && (next === "+" || next === "*" || next === "?" || next === "{"))
        return true;
      if (hasQuantifier && stack.length > 0) stack[stack.length - 1] = true;
      continue;
    }
    if (ch === "+" || ch === "*" || ch === "?" || ch === "{") {
      if (stack.length > 0) stack[stack.length - 1] = true;
    }
  }
  return false;
}

function safePattern(pattern: string): boolean {
  try {
    if (hasUnsafeNestedQuantifier(pattern)) return false;
    new RegExp(pattern);
    return true;
  } catch {
    return false;
  }
}

const argBase = {
  name: z.string().regex(ARG_NAME),
  flag: z.string().regex(ARG_FLAG).optional(),
  required: z.boolean().optional(),
};

const StringArgSchema = z
  .object({
    ...argBase,
    type: z.literal("string"),
    maxLength: z.number().int().min(1).max(4096).default(256),
    pattern: z.string().min(1).max(128).refine(safePattern, "pattern 不安全或无效").optional(),
  })
  .strict();

const IntegerArgSchema = z
  .object({
    ...argBase,
    type: z.literal("integer"),
    min: z.number().int().safe(),
    max: z.number().int().safe(),
  })
  .strict();

const NumberArgSchema = z
  .object({
    ...argBase,
    type: z.literal("number"),
    min: CanonicalDecimalStringSchema,
    max: CanonicalDecimalStringSchema,
  })
  .strict();

const BooleanArgSchema = z
  .object({
    ...argBase,
    type: z.literal("boolean"),
  })
  .strict();

const EnumArgSchema = z
  .object({
    ...argBase,
    type: z.literal("enum"),
    values: z
      .array(z.string().min(1).max(64))
      .min(1)
      .max(32)
      .refine((values) => new Set(values).size === values.length),
  })
  .strict();

const FileArgSchema = z
  .object({
    ...argBase,
    type: z.literal("file"),
    access: z.enum(["read", "write"]),
    accept: z.array(z.string().min(1).max(64)).max(16).optional(),
    maxBytes: z
      .number()
      .int()
      .min(1)
      .max(MAX_COMMAND_FILE_BYTES)
      .default(DEFAULT_COMMAND_FILE_BYTES),
  })
  .strict();

export const CommandArgSpecSchema = z
  .discriminatedUnion("type", [
    StringArgSchema,
    IntegerArgSchema,
    NumberArgSchema,
    BooleanArgSchema,
    EnumArgSchema,
    FileArgSchema,
  ])
  .superRefine((arg, ctx) => {
    if (arg.type === "integer") {
      if (Object.is(arg.min, -0) || Object.is(arg.max, -0) || arg.min > arg.max)
        ctx.addIssue({ code: z.ZodIssueCode.custom, message: "整数范围无效", path: ["min"] });
    }
    if (arg.type === "number" && !(Number(arg.min) <= Number(arg.max)))
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: "数值范围无效", path: ["min"] });
  });
export type CommandArgSpec = z.infer<typeof CommandArgSpecSchema>;

export const CommandLimitsSchema = z
  .object({
    timeoutMs: z
      .number()
      .int()
      .min(MIN_COMMAND_TIMEOUT_MS)
      .max(MAX_COMMAND_TIMEOUT_MS)
      .default(DEFAULT_COMMAND_TIMEOUT_MS),
    memoryPages: z
      .number()
      .int()
      .min(1)
      .max(MAX_COMMAND_MEMORY_PAGES)
      .default(DEFAULT_COMMAND_MEMORY_PAGES),
  })
  .strict();

export const CommandDeclarationSchema = z
  .object({
    id: z.string().regex(COMMAND_ID),
    module: z.string().max(256).regex(MODULE_PATH),
    entrypoint: z.string().regex(ENTRYPOINT).default("_start"),
    purpose: z.string().trim().min(4).max(160).refine(noEmoji, "用途说明不能包含 Emoji"),
    args: z.array(CommandArgSpecSchema).max(MAX_COMMAND_ARGS),
    stdin: z.enum(["none", "text", "json", "bytes"]).default("none"),
    stdout: z.enum(["none", "text", "json", "bytes"]).default("text"),
    limits: CommandLimitsSchema,
  })
  .strict()
  .superRefine((decl, ctx) => {
    const names = new Set<string>();
    const flags = new Set<string>();
    for (const arg of decl.args) {
      if (names.has(arg.name))
        ctx.addIssue({ code: z.ZodIssueCode.custom, message: "参数名重复", path: ["args"] });
      names.add(arg.name);
      if (arg.flag !== undefined) {
        if (flags.has(arg.flag))
          ctx.addIssue({ code: z.ZodIssueCode.custom, message: "参数 flag 重复", path: ["args"] });
        flags.add(arg.flag);
      }
    }
  });
export type CommandDeclaration = z.infer<typeof CommandDeclarationSchema>;

export const CommandsPermissionsSchema = z
  .array(CommandDeclarationSchema)
  .min(1)
  .max(16)
  .refine((commands) => new Set(commands.map((command) => command.id)).size === commands.length);
export type CommandsPermissions = z.infer<typeof CommandsPermissionsSchema>;

export interface CommandReadFile {
  name: string;
  virtualPath: string;
  handleId: string;
  maxBytes: number;
}

export interface CommandWriteFile {
  name: string;
  virtualPath: string;
  maxBytes: number;
}

export interface CommandInvocation {
  argv: string[];
  readFiles: CommandReadFile[];
  writeFiles: CommandWriteFile[];
}

const HANDLE_UUID =
  /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$/;

function invalidArg(message: string): never {
  throw Error(message);
}

function pushArg(argv: string[], flag: string | undefined, value: string) {
  if (flag !== undefined) argv.push(flag);
  argv.push(value);
}

export function buildCommandInvocation(
  decl: z.input<typeof CommandDeclarationSchema> | CommandDeclaration,
  inputArgs: Record<string, unknown>,
): CommandInvocation {
  const command = CommandDeclarationSchema.parse(decl);
  if (!inputArgs || typeof inputArgs !== "object" || Array.isArray(inputArgs))
    invalidArg("Invalid command arguments");
  const declared = new Set(command.args.map((arg) => arg.name));
  for (const key of Object.keys(inputArgs)) {
    if (!declared.has(key)) invalidArg(`Unknown command argument: ${key}`);
  }
  const argv = [command.id];
  const readFiles: CommandReadFile[] = [];
  const writeFiles: CommandWriteFile[] = [];
  for (const arg of command.args) {
    const present = Object.prototype.hasOwnProperty.call(inputArgs, arg.name);
    const raw = present ? inputArgs[arg.name] : undefined;
    if (raw === undefined) {
      if (arg.type === "file" && arg.access === "write") {
        const virtualPath = `/out/${arg.name}`;
        writeFiles.push({ name: arg.name, virtualPath, maxBytes: arg.maxBytes });
        pushArg(argv, arg.flag, virtualPath);
        continue;
      }
      if (arg.required) invalidArg(`Missing required command argument: ${arg.name}`);
      continue;
    }
    if (arg.type === "file") {
      if (arg.access === "write") invalidArg(`Unexpected value for output argument: ${arg.name}`);
      if (typeof raw !== "string" || raw.includes("\0") || !HANDLE_UUID.test(raw))
        invalidArg(`Invalid file handle for argument: ${arg.name}`);
      const virtualPath = `/in/${arg.name}`;
      readFiles.push({ name: arg.name, virtualPath, handleId: raw, maxBytes: arg.maxBytes });
      pushArg(argv, arg.flag, virtualPath);
      continue;
    }
    if (arg.type === "string") {
      if (typeof raw !== "string" || raw.includes("\0") || [...raw].length > arg.maxLength)
        invalidArg(`Invalid string argument: ${arg.name}`);
      if (arg.pattern !== undefined && !new RegExp(arg.pattern).test(raw))
        invalidArg(`String argument does not match pattern: ${arg.name}`);
      pushArg(argv, arg.flag, raw);
      continue;
    }
    if (arg.type === "integer") {
      if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < arg.min || raw > arg.max)
        invalidArg(`Invalid integer argument: ${arg.name}`);
      pushArg(argv, arg.flag, String(Object.is(raw, -0) ? 0 : raw));
      continue;
    }
    if (arg.type === "number") {
      if (
        typeof raw !== "number" ||
        !Number.isFinite(raw) ||
        Object.is(raw, -0) ||
        raw < Number(arg.min) ||
        raw > Number(arg.max)
      )
        invalidArg(`Invalid number argument: ${arg.name}`);
      pushArg(argv, arg.flag, String(raw));
      continue;
    }
    if (arg.type === "enum") {
      if (typeof raw !== "string" || raw.includes("\0") || !arg.values.includes(raw))
        invalidArg(`Invalid enum argument: ${arg.name}`);
      pushArg(argv, arg.flag, raw);
      continue;
    }
    if (typeof raw !== "boolean") invalidArg(`Invalid boolean argument: ${arg.name}`);
    if (arg.flag !== undefined) {
      if (raw) argv.push(arg.flag);
    } else argv.push(raw ? "true" : "false");
  }
  return { argv, readFiles, writeFiles };
}

const lexical = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

function normalizeCommandArg(arg: CommandArgSpec): CommandArgSpec {
  if (arg.type === "enum") return { ...arg, values: [...arg.values].sort(lexical) };
  if (arg.type === "file" && arg.accept !== undefined)
    return { ...arg, accept: [...arg.accept].sort(lexical) };
  return arg;
}

export function normalizeCommands(commands: readonly CommandDeclaration[]) {
  return commands
    .map((command) => {
      const parsed = CommandDeclarationSchema.parse(command);
      return {
        ...parsed,
        args: parsed.args.map(normalizeCommandArg).sort((a, b) => lexical(a.name, b.name)),
      };
    })
    .sort((a, b) => lexical(a.id, b.id));
}

export const COMMANDS_POLICY_HASH_DOMAIN = "daydream-commands-policy-v1\0";

export function canonicalCommandsPolicyPayload(
  commands: readonly CommandDeclaration[],
  moduleDigestsByPath: Record<string, string>,
): string {
  const normalized = normalizeCommands(commands);
  const modules = Object.keys(moduleDigestsByPath)
    .sort(lexical)
    .map((path) => ({ path, sha256: moduleDigestsByPath[path]! }));
  return COMMANDS_POLICY_HASH_DOMAIN + canonicalPolicyJcs({ commands: normalized, modules });
}

export async function computeCommandsPolicyHash(
  commands: readonly CommandDeclaration[],
  moduleDigestsByPath: Record<string, string>,
): Promise<string> {
  const bytes = new TextEncoder().encode(
    canonicalCommandsPolicyPayload(commands, moduleDigestsByPath),
  );
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export interface CommandsPolicySnapshot {
  commands: readonly CommandDeclaration[];
  moduleDigestsByPath?: Record<string, string>;
  wasmDigestsByPath?: Record<string, string>;
  moduleDigests?: Record<string, string>;
  modules?: Record<string, string>;
  wasmDigests?: Record<string, string>;
}

export type CommandsPolicyInput =
  | readonly CommandDeclaration[]
  | CommandsPolicySnapshot
  | null
  | undefined;

export interface CommandsPolicyDiff {
  added: string[];
  modified: string[];
  removed: string[];
  modulesChanged: string[];
}

function snapshot(input: CommandsPolicyInput): {
  commands: readonly CommandDeclaration[];
  modules: Record<string, string>;
} {
  if (Array.isArray(input))
    return { commands: input as readonly CommandDeclaration[], modules: {} };
  if (!input || typeof input !== "object") return { commands: [], modules: {} };
  const value = input as CommandsPolicySnapshot;
  const modules =
    value.moduleDigestsByPath ??
    value.wasmDigestsByPath ??
    value.moduleDigests ??
    value.modules ??
    value.wasmDigests ??
    {};
  return { commands: Array.isArray(value.commands) ? value.commands : [], modules };
}

export function diffCommandsPolicies(
  prev: CommandsPolicyInput,
  next: CommandsPolicyInput,
  prevModuleDigests?: Record<string, string>,
  nextModuleDigests?: Record<string, string>,
): CommandsPolicyDiff {
  const before = snapshot(prev);
  const after = snapshot(next);
  const beforeModules = prevModuleDigests ?? before.modules;
  const afterModules = nextModuleDigests ?? after.modules;
  const beforeMap = new Map(
    normalizeCommands(before.commands).map((command) => [command.id, command] as const),
  );
  const afterMap = new Map(
    normalizeCommands(after.commands).map((command) => [command.id, command] as const),
  );
  const added: string[] = [];
  const modified: string[] = [];
  const removed: string[] = [];
  for (const id of [...afterMap.keys()].sort(lexical)) {
    const nextCommand = afterMap.get(id)!;
    const prevCommand = beforeMap.get(id);
    if (!prevCommand) added.push(id);
    else if (canonicalPolicyJcs(prevCommand) !== canonicalPolicyJcs(nextCommand)) modified.push(id);
  }
  for (const id of [...beforeMap.keys()].sort(lexical)) {
    if (!afterMap.has(id)) removed.push(id);
  }
  const modulePaths = new Set([...Object.keys(beforeModules), ...Object.keys(afterModules)]);
  const modulesChanged = [...modulePaths]
    .filter((path) => beforeModules[path] !== afterModules[path])
    .sort(lexical);
  return { added, modified, removed, modulesChanged };
}
