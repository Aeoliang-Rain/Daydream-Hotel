import { z } from "zod";

export const ALLOWED_UPLOAD_MIMES = [
  "image/jpeg",
  "image/png",
  "image/webp",
  "image/gif",
  "application/pdf",
  "text/plain",
  "application/json",
] as const;

export const AllowedUploadMimeSchema = z.enum(ALLOWED_UPLOAD_MIMES);
export type AllowedUploadMime = z.infer<typeof AllowedUploadMimeSchema>;

export const DEFAULT_MAX_UPLOAD_MB = 15;

export const UploadedFileDtoSchema = z.object({
  id: z.string().uuid(),
  url: z.string(),
  originalName: z.string(),
  mimeType: z.string(),
  sizeBytes: z.number().int().min(0),
  width: z.number().int().nullable(),
  height: z.number().int().nullable(),
  createdAt: z.string(),
});

export type UploadedFileDto = z.infer<typeof UploadedFileDtoSchema>;
