import { z } from "zod";

export const UserRoleSchema = z.enum(["admin", "member"]);
export type UserRole = z.infer<typeof UserRoleSchema>;

export const UsernameSchema = z
  .string()
  .trim()
  .min(2, "用户名至少 2 个字符")
  .max(32, "用户名不超过 32 个字符")
  .regex(/^[a-zA-Z0-9_-]+$/, "用户名仅支持字母、数字、下划线与连字符");

export const DisplayNameSchema = z
  .string()
  .trim()
  .min(1, "显示名称不能为空")
  .max(48, "显示名称不超过 48 个字符");

export const PasswordSchema = z
  .string()
  .min(8, "密码长度至少 8 位")
  .max(128, "密码长度不超过 128 位");

export const MemberSummarySchema = z.object({
  id: z.string().uuid(),
  username: z.string(),
  displayName: z.string(),
  avatarUrl: z.string().nullable(),
  role: UserRoleSchema,
});
export type MemberSummary = z.infer<typeof MemberSummarySchema>;

export const AuthorBadgeSchema = z.object({
  id: z.string().uuid(),
  displayName: z.string(),
  avatarUrl: z.string().nullable(),
});
export type AuthorBadge = z.infer<typeof AuthorBadgeSchema>;

export const PasskeyDeviceDtoSchema = z.object({
  id: z.string(),
  name: z.string(),
  deviceType: z.string(),
  backedUp: z.boolean(),
  createdAt: z.string(),
});
export type PasskeyDeviceDto = z.infer<typeof PasskeyDeviceDtoSchema>;

export const CurrentUserDtoSchema = MemberSummarySchema.extend({
  avatarFileId: z.string().uuid().nullable(),
  createdAt: z.string(),
  passkeys: z.array(PasskeyDeviceDtoSchema),
});
export type CurrentUserDto = z.infer<typeof CurrentUserDtoSchema>;

export const LoginRequestSchema = z.object({
  username: z.string().trim().min(1).max(128),
  password: z.string().min(1).max(1024),
});
export type LoginRequest = z.infer<typeof LoginRequestSchema>;

export const RegisterWithInviteRequestSchema = z.object({
  inviteCode: z.string().trim().min(3).max(32),
  username: UsernameSchema,
  displayName: DisplayNameSchema,
  password: PasswordSchema,
});
export type RegisterWithInviteRequest = z.infer<typeof RegisterWithInviteRequestSchema>;

export const UpdateProfileRequestSchema = z
  .object({
    displayName: DisplayNameSchema.optional(),
    avatarFileId: z.string().uuid().nullable().optional(),
    currentPassword: z.string().min(1).max(1024).optional(),
    newPassword: PasswordSchema.optional(),
  })
  .refine(
    (val) => {
      if (val.newPassword && !val.currentPassword) return false;
      return true;
    },
    { message: "修改密码时必须提供当前密码", path: ["currentPassword"] },
  );
export type UpdateProfileRequest = z.infer<typeof UpdateProfileRequestSchema>;

export const CreateInviteRequestSchema = z.object({
  maxUses: z.number().int().min(1).max(100).default(1),
  expiresInHours: z.number().int().min(1).max(720).default(72),
  note: z.string().trim().max(120).optional(),
});
export type CreateInviteRequest = z.infer<typeof CreateInviteRequestSchema>;

export const InviteCodeDtoSchema = z.object({
  id: z.string().uuid(),
  code: z.string(),
  note: z.string().nullable(),
  createdBy: AuthorBadgeSchema,
  maxUses: z.number().int(),
  usedCount: z.number().int(),
  expiresAt: z.string(),
  revokedAt: z.string().nullable(),
  createdAt: z.string(),
  isUsable: z.boolean(),
});
export type InviteCodeDto = z.infer<typeof InviteCodeDtoSchema>;
