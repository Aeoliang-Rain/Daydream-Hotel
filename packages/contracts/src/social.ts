import { z } from "zod";
import { AuthorBadgeSchema } from "./auth.js";
import { AppSlugSchema } from "./miniapp.js";

/** DH-SPEC-01 section 5.3 平台标准 4 项纯 SVG 互动表态枚举（严禁 Emoji） */
export const REACTION_TYPES = ["flame", "sparkles", "thumb_up", "heart"] as const;
export const ReactionTypeSchema = z.enum(REACTION_TYPES);
export type ReactionType = z.infer<typeof ReactionTypeSchema>;

export const REACTION_LABELS: Record<ReactionType, string> = {
  flame: "热门",
  sparkles: "有创意",
  thumb_up: "实用",
  heart: "喜欢",
};

export const ReactionCountsSchema = z.object({
  flame: z.number().int().min(0),
  sparkles: z.number().int().min(0),
  thumb_up: z.number().int().min(0),
  heart: z.number().int().min(0),
});
export type ReactionCounts = z.infer<typeof ReactionCountsSchema>;

export const ReactionSummaryDtoSchema = z.object({
  counts: ReactionCountsSchema,
  viewerReacted: z.array(ReactionTypeSchema),
});
export type ReactionSummaryDto = z.infer<typeof ReactionSummaryDtoSchema>;

export const TargetKeySchema = z
  .string()
  .trim()
  .min(1)
  .max(128)
  .regex(/^[a-zA-Z0-9_:.-]+$/, "targetKey 格式非法")
  .default("root");

export const ReactionToggleRequestSchema = z.object({
  targetKey: TargetKeySchema.default("root"),
  reactionType: ReactionTypeSchema,
});
export type ReactionToggleRequest = z.infer<typeof ReactionToggleRequestSchema>;

export const CommentDtoSchema = z.object({
  id: z.string().uuid(),
  content: z.string(),
  author: AuthorBadgeSchema,
  createdAt: z.string(),
  canDelete: z.boolean().optional(),
});
export type CommentDto = z.infer<typeof CommentDtoSchema>;

export const CreateCommentRequestSchema = z.object({
  targetKey: TargetKeySchema.default("root"),
  content: z.string().trim().min(1, "评论内容不能为空").max(1000, "评论长度不超过 1000 字符"),
});
export type CreateCommentRequest = z.infer<typeof CreateCommentRequestSchema>;

export const SocialSummaryDtoSchema = z.object({
  appSlug: z.string(),
  targetKey: z.string(),
  reactions: ReactionSummaryDtoSchema,
  comments: z.array(CommentDtoSchema),
});
export type SocialSummaryDto = z.infer<typeof SocialSummaryDtoSchema>;

export const ActivityEventTypeSchema = z.enum(["app_updated", "comment_posted", "milestone"]);
export type ActivityEventType = z.infer<typeof ActivityEventTypeSchema>;

export const ActivityEventDtoSchema = z.object({
  id: z.string().uuid(),
  actor: AuthorBadgeSchema,
  appSlug: z.string(),
  eventType: ActivityEventTypeSchema,
  summary: z.string(),
  payload: z.record(z.unknown()).nullable(),
  createdAt: z.string(),
});
export type ActivityEventDto = z.infer<typeof ActivityEventDtoSchema>;

export const AnnounceFeedRequestSchema = z.object({
  appSlug: AppSlugSchema,
  summary: z.string().trim().min(1).max(280),
  eventType: z.enum(["app_updated", "milestone"]).default("milestone"),
  payload: z.record(z.unknown()).optional(),
});
export type AnnounceFeedRequest = z.infer<typeof AnnounceFeedRequestSchema>;

export const FeedQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(100).default(20),
  cursor: z.string().optional(),
});
export type FeedQuery = z.infer<typeof FeedQuerySchema>;
