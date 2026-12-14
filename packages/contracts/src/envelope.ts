import { z } from "zod";
import { type ApiErrorBody, ApiErrorBodySchema } from "./errors.js";

export const CursorPaginationMetaSchema = z.object({
  nextCursor: z.string().nullable(),
  hasMore: z.boolean(),
});

export type CursorPaginationMeta = z.infer<typeof CursorPaginationMetaSchema>;

export function apiSuccessSchema<T extends z.ZodTypeAny>(dataSchema: T) {
  return z.object({
    ok: z.literal(true),
    data: dataSchema,
  });
}

export function apiPaginatedSuccessSchema<T extends z.ZodTypeAny>(itemSchema: T) {
  return z.object({
    ok: z.literal(true),
    data: z.array(itemSchema),
    meta: CursorPaginationMetaSchema,
  });
}

export const ApiErrorEnvelopeSchema = z
  .object({
    ok: z.literal(false),
    error: ApiErrorBodySchema,
  })
  .strict();

export interface ApiSuccess<T> {
  ok: true;
  data: T;
}

export interface ApiPaginatedSuccess<T> {
  ok: true;
  data: T[];
  meta: CursorPaginationMeta;
}

export interface ApiFailure {
  ok: false;
  error: ApiErrorBody;
}

export type ApiEnvelope<T> = ApiSuccess<T> | ApiFailure;
export type ApiPaginatedEnvelope<T> = ApiPaginatedSuccess<T> | ApiFailure;
