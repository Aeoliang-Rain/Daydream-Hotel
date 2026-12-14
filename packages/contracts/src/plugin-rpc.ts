import { z } from "zod";
import { MemberSummarySchema } from "./auth.js";
import { CursorPaginationMetaSchema } from "./envelope.js";
import { UploadedFileDtoSchema } from "./files.js";
import {
  CollectionCreateRequestSchema,
  CollectionNameSchema,
  CollectionPatchRequestSchema,
  CollectionRecordDtoSchema,
  KvKeySchema,
  KvPutRequestSchema,
  KvScopeSchema,
  KvValueDtoSchema,
} from "./miniapp.js";
import { ActivityEventDtoSchema, AnnounceFeedRequestSchema, TargetKeySchema } from "./social.js";
const id = z.number().int().positive().safe();
const fileId = z.string().uuid();
const empty = z.object({}).strict();
const collection = CollectionNameSchema;
const key = KvKeySchema;
const kv = z.object({ key, scope: KvScopeSchema }).strict();
const deleted = z.object({ deleted: z.boolean() }).strict();
const request = <K extends string, T extends z.ZodTypeAny>(op: K, args: T) =>
  z.object({ type: z.literal("request"), id, op: z.literal(op), args }).strict();
export const GuestRequestSchema = z.discriminatedUnion("op", [
  request("members", empty),
  request(
    "requestShareCard",
    z
      .object({
        title: z.string().trim().min(1).max(128),
        summary: z.string().max(512),
        deepLinkState: z.record(z.unknown()).optional(),
      })
      .strict() satisfies z.ZodType<ShareCardRpcInput>,
  ),
  request("asset", z.object({ fileId }).strict()),
  request(
    "upload",
    z
      .object({
        file: z.custom<File>(
          (v) =>
            typeof File !== "undefined" &&
            v instanceof File &&
            v.name.length <= 255 &&
            v.size <= 25 * 1048576,
        ),
      })
      .strict(),
  ),
  request(
    "drawer",
    z
      .object({ targetKey: TargetKeySchema.optional(), title: z.string().max(80).optional() })
      .strict(),
  ),
  request("announce", AnnounceFeedRequestSchema.omit({ appSlug: true }).strict()),
  request("read", kv),
  request("remove", kv),
  request("write", z.object({ key, body: KvPutRequestSchema.strict() }).strict()),
  request(
    "list",
    z
      .object({
        collection,
        limit: z.number().int().min(1).max(200),
        order: z.enum(["asc", "desc"]),
        mineOnly: z.boolean(),
        filter: z.string().max(8192),
        cursor: z.string().max(2048).nullable(),
      })
      .strict(),
  ),
  request(
    "create",
    z.object({ collection, body: CollectionCreateRequestSchema.strict() }).strict(),
  ),
  request(
    "patch",
    z.object({ collection, id: fileId, body: CollectionPatchRequestSchema.strict() }).strict(),
  ),
  request("delete", z.object({ collection, id: fileId }).strict()),
]);
export type GuestRequest = z.infer<typeof GuestRequestSchema>;
export const guestResults = {
  members: z.array(MemberSummarySchema.strict()),
  asset: z.custom<Blob>((v) => v instanceof Blob && v.size <= 25 * 1048576),
  upload: UploadedFileDtoSchema.strict(),
  drawer: z.union([
    z.literal(true),
    z
      .object({ deprecated: z.literal(true), code: z.literal("DEPRECATED_COMMENT_DRAWER") })
      .strict(),
  ]) satisfies z.ZodType<CommentDrawerRpcResult>,
  requestShareCard: z.discriminatedUnion("ok", [
    z
      .object({
        ok: z.literal(true),
        messageId: z.string().min(1).max(128),
        eventSeq: z.string().regex(/^[1-9][0-9]*$/),
      })
      .strict(),
    z
      .object({
        ok: z.literal(false),
        code: z.enum([
          "SHARE_FORBIDDEN_UNPUBLISHED",
          "SHARE_CANCELLED",
          "SHARE_RATE_LIMITED",
          "CONNECTION_CHANGED",
          "CHAT_UNAVAILABLE",
        ]),
      })
      .strict(),
  ]) satisfies z.ZodType<ShareCardRpcResult>,
  announce: ActivityEventDtoSchema.strict(),
  read: KvValueDtoSchema.strict(),
  write: KvValueDtoSchema.strict(),
  remove: deleted,
  list: z
    .object({
      data: z.array(CollectionRecordDtoSchema.strict()).max(200),
      meta: CursorPaginationMetaSchema.strict(),
    })
    .strict(),
  create: CollectionRecordDtoSchema.strict(),
  patch: CollectionRecordDtoSchema.strict(),
  delete: deleted,
};
export const ReplySchema = z.discriminatedUnion("type", [
  z.object({ type: z.literal("result"), id, data: z.unknown() }).strict(),
  z.object({ type: z.literal("error"), id, conflict: z.boolean() }).strict(),
]);
export function checkMessage(value: unknown, max = 327680) {
  if (new TextEncoder().encode(JSON.stringify(value)).byteLength > max) throw Error("消息超限");
}

// 互动抽屉退役兼容与小程序卡片分享 RPC 结果联合（保持既有 MessagePort 通道兼容）
export type CommentDrawerRpcResult = true | { deprecated: true; code: "DEPRECATED_COMMENT_DRAWER" };

export interface ShareCardRpcInput {
  title: string;
  summary: string;
  deepLinkState?: Record<string, unknown>;
}

export type ShareCardRpcResult =
  | { ok: true; messageId: string; eventSeq: string }
  | {
      ok: false;
      code:
        | "SHARE_FORBIDDEN_UNPUBLISHED"
        | "SHARE_CANCELLED"
        | "SHARE_RATE_LIMITED"
        | "CONNECTION_CHANGED"
        | "CHAT_UNAVAILABLE";
    };
