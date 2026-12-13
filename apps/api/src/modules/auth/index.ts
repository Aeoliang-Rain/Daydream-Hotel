import {
  CreateInviteRequestSchema,
  type CurrentUserDto,
  CurrentUserDtoSchema,
  InviteCodeDtoSchema,
  LoginRequestSchema,
  MemberSummarySchema,
  PasskeyDeviceDtoSchema,
  RegisterWithInviteRequestSchema,
  UpdateProfileRequestSchema,
  apiSuccessSchema,
} from "@daydream/contracts";
import { strongPassword } from "@daydream/contracts/password-policy";
import { createRoute, z } from "@hono/zod-openapi";
import { and, asc, desc, eq, gt, isNull, lt, sql } from "drizzle-orm";
import type { Context } from "hono";
import type { AppDatabase } from "../../db/index.js";
import * as schema from "../../db/schema/index.js";
import { authHeaders, authResult, createAuth } from "../../lib/auth.js";
import {
  generateInviteCodeString,
  hashPasswordArgon2id,
  verifyPasswordArgon2id,
} from "../../lib/crypto.js";
import { AppException, ok } from "../../lib/http.js";
import { createOpenApiRouter, openApiErrorResponses } from "../../lib/openapi.js";
import { requireAdminUser, requireAuthUser } from "../../middlewares/auth-guard.js";
import { extractClientIp } from "../../middlewares/rate-limit.js";
import type { ApiEnv } from "../../types.js";

function avatarUrlFromValidFileId(validFileId: string | null | undefined): string | null {
  return validFileId ? `/api/v1/files/${validFileId}` : null;
}

async function buildCurrentUserDto(db: AppDatabase, userId: string): Promise<CurrentUserDto> {
  const rows = await db
    .select({
      id: schema.users.id,
      username: schema.users.username,
      displayName: schema.users.displayName,
      role: schema.users.role,
      createdAt: schema.users.createdAt,
      validAvatarFileId: schema.files.id,
    })
    .from(schema.users)
    .leftJoin(schema.files, eq(schema.users.avatarFileId, schema.files.id))
    .where(eq(schema.users.id, userId))
    .limit(1);

  const user = rows[0];
  if (!user) {
    throw new AppException("RESOURCE_NOT_FOUND", "当前用户不存在");
  }

  const userPasskeys = await db
    .select()
    .from(schema.passkeys)
    .where(eq(schema.passkeys.userId, userId))
    .orderBy(desc(schema.passkeys.createdAt));

  const validAvatarId = user.validAvatarFileId ?? null;
  return {
    id: user.id,
    username: user.username,
    displayName: user.displayName,
    avatarFileId: validAvatarId,
    avatarUrl: avatarUrlFromValidFileId(validAvatarId),
    role: user.role,
    createdAt: user.createdAt.toISOString(),
    passkeys: userPasskeys.map((pk) => ({
      id: pk.id,
      name: pk.name,
      deviceType: pk.deviceType,
      backedUp: pk.backedUp,
      createdAt: pk.createdAt.toISOString(),
    })),
  };
}

function passwordSignIn(
  auth: ReturnType<typeof createAuth>,
  headers: Headers,
  username: string,
  password: string,
) {
  return auth.api.signInEmail({
    headers,
    body: { email: `${username}@daydream.internal`, password },
    returnHeaders: true,
  });
}

export function createAuthModule() {
  const router = createOpenApiRouter();
  let nextCleanup = 0;
  async function cleanup(db: AppDatabase) {
    if (Date.now() < nextCleanup) return;
    nextCleanup = Date.now() + 60000;
    const table = schema.verifications;
    await db
      .delete(table)
      .where(
        sql`${table.id} in (select id from ${table} where expires_at <= now() order by expires_at limit 256)`,
      );
  }
  // 1. 凭邀请码注册账号
  const registerRoute = createRoute({
    method: "post",
    path: "/auth/register-with-invite",
    tags: ["Auth & Members"],
    summary: "凭有效邀请码注册成员账号并自动登录",
    request: {
      body: {
        required: true,
        content: {
          "application/json": { schema: RegisterWithInviteRequestSchema },
        },
      },
    },
    responses: {
      201: {
        description: "注册并建立会话成功",
        content: {
          "application/json": { schema: apiSuccessSchema(CurrentUserDtoSchema) },
        },
      },
      ...openApiErrorResponses,
    },
  });

  router.openapi(registerRoute, async (c) => {
    const db = c.get("db");
    const body = c.req.valid("json");
    const normalizedUsername = body.username.trim().toLowerCase();
    if (
      !strongPassword(body.password, normalizedUsername, body.displayName, c.get("config").appName)
    )
      throw new AppException("VALIDATION_FAILED", "请使用更难猜的密码");
    const [available] = await db
      .select({ id: schema.inviteCodes.id })
      .from(schema.inviteCodes)
      .where(
        and(
          eq(schema.inviteCodes.code, body.inviteCode),
          isNull(schema.inviteCodes.revokedAt),
          gt(schema.inviteCodes.expiresAt, new Date()),
          lt(schema.inviteCodes.usedCount, schema.inviteCodes.maxUses),
        ),
      );
    if (!available) throw new AppException("INVITE_INVALID", "邀请码不可用");
    const [taken] = await db
      .select({ id: schema.users.id })
      .from(schema.users)
      .where(eq(schema.users.username, normalizedUsername));
    if (taken) throw new AppException("DUPLICATE_ENTRY", "该用户名已被其他成员占用");
    const passwordHash = await hashPasswordArgon2id(body.password);

    const identity = await authResult(
      c,
      db.transaction(async (tx) => {
        const now = new Date();
        const [invite] = await tx
          .select()
          .from(schema.inviteCodes)
          .where(eq(schema.inviteCodes.code, body.inviteCode.trim()))
          .limit(1);

        if (
          !invite ||
          invite.revokedAt !== null ||
          invite.expiresAt.getTime() <= now.getTime() ||
          invite.usedCount >= invite.maxUses
        ) {
          throw new AppException(
            "INVITE_INVALID",
            "邀请码不存在、已过期、已被作废或已达使用次数上限",
          );
        }

        const [existingUser] = await tx
          .select({ id: schema.users.id })
          .from(schema.users)
          .where(eq(schema.users.username, normalizedUsername))
          .limit(1);

        if (existingUser) {
          throw new AppException("DUPLICATE_ENTRY", "该用户名已被其他成员占用");
        }

        const updatedInvite = await tx
          .update(schema.inviteCodes)
          .set({ usedCount: sql`${schema.inviteCodes.usedCount} + 1` })
          .where(
            and(
              eq(schema.inviteCodes.id, invite.id),
              isNull(schema.inviteCodes.revokedAt),
              gt(schema.inviteCodes.expiresAt, now),
              lt(schema.inviteCodes.usedCount, schema.inviteCodes.maxUses),
            ),
          )
          .returning({ id: schema.inviteCodes.id });

        if (updatedInvite.length === 0) {
          throw new AppException("INVITE_INVALID", "邀请码名额刚被用完，请联系管理员获取新码");
        }

        const [created] = await tx
          .insert(schema.users)
          .values({
            username: normalizedUsername,
            displayName: body.displayName.trim(),
            email: `${normalizedUsername}@daydream.internal`,
            emailVerified: true,
            role: "member",
            isActive: true,
          })
          .returning({ id: schema.users.id });

        if (!created) {
          throw new AppException("INTERNAL_ERROR", "创建成员记录失败");
        }

        await tx.insert(schema.accounts).values({
          userId: created.id,
          accountId: created.id,
          providerId: "credential",
          passwordHash,
        });
        return passwordSignIn(
          createAuth(tx, c.get("config")),
          authHeaders(c),
          normalizedUsername,
          body.password,
        );
      }),
    );

    const dto = await buildCurrentUserDto(db, identity.user.id);
    return ok(c, dto, 201);
  });

  // 2. 账号密码登录
  const loginRoute = createRoute({
    method: "post",
    path: "/auth/login",
    tags: ["Auth & Members"],
    summary: "成员账号密码登录（Argon2id）",
    request: {
      body: {
        required: true,
        content: {
          "application/json": { schema: LoginRequestSchema },
        },
      },
    },
    responses: {
      200: {
        description: "登录成功，生产会话使用 HttpOnly Cookie",
        content: {
          "application/json": { schema: apiSuccessSchema(CurrentUserDtoSchema) },
        },
      },
      ...openApiErrorResponses,
    },
  });

  router.openapi(loginRoute, async (c) => {
    const body = c.req.valid("json");
    const normalizedUsername = body.username.trim().toLowerCase();
    c.get("limits").loginAccountLimiter.consume(
      `login:${extractClientIp(c)}:${normalizedUsername}`,
    );

    const identity = await authResult(
      c,
      passwordSignIn(c.get("auth"), authHeaders(c), normalizedUsername, body.password),
    );
    const dto = await buildCurrentUserDto(c.get("db"), identity.user.id);
    return ok(c, dto);
  });

  // 3. 退出登录
  const logoutRoute = createRoute({
    method: "post",
    path: "/auth/logout",
    tags: ["Auth & Members"],
    summary: "销毁当前服务端会话并清除 Cookie",
    responses: {
      200: {
        description: "退出成功",
        content: {
          "application/json": {
            schema: apiSuccessSchema(z.object({ loggedOut: z.literal(true) })),
          },
        },
      },
      ...openApiErrorResponses,
    },
  });

  router.openapi(logoutRoute, async (c) => {
    await authResult(
      c,
      c.get("auth").api.signOut({ headers: authHeaders(c), returnHeaders: true }),
    );
    const active = c.get("session");
    if (active) await c.get("db").delete(schema.sessions).where(eq(schema.sessions.id, active.id));
    return ok(c, { loggedOut: true as const });
  });

  // 4. 当前登录成员详情
  const meRoute = createRoute({
    method: "get",
    path: "/auth/me",
    tags: ["Auth & Members"],
    summary: "获取当前登录成员资料与已绑定 Passkey 列表",
    responses: {
      200: {
        description: "当前成员详情",
        content: {
          "application/json": { schema: apiSuccessSchema(CurrentUserDtoSchema) },
        },
      },
      ...openApiErrorResponses,
    },
  });

  router.openapi(meRoute, async (c) => {
    const user = requireAuthUser(c);
    const dto = await buildCurrentUserDto(c.get("db"), user.id);
    return ok(c, dto);
  });

  // 5. WebAuthn Passkey 登录挑战（同时支持 GET 与 POST 以兼容标准客户端与 DH-SPEC-02 约定）
  async function handleGenerateAuthenticateOptions(c: Context<ApiEnv>, usernameHint?: string) {
    await cleanup(c.get("db"));
    const options = await authResult(
      c,
      c.get("auth").api.generatePasskeyAuthenticationOptions({
        headers: authHeaders(c),
        returnHeaders: true,
      }),
    );
    if (usernameHint?.trim()) {
      const credentials = await c
        .get("db")
        .select({ id: schema.passkeys.credentialId, transports: schema.passkeys.transports })
        .from(schema.passkeys)
        .innerJoin(schema.users, eq(schema.passkeys.userId, schema.users.id))
        .where(
          and(
            eq(schema.users.username, usernameHint.trim().toLowerCase()),
            eq(schema.users.isActive, true),
          ),
        );
      if (credentials.length)
        return ok(c, {
          ...options,
          allowCredentials: credentials.map((key) => ({
            id: key.id,
            transports: key.transports?.split(","),
          })),
        } as Record<string, unknown>);
    }
    return ok(c, { ...options } as Record<string, unknown>);
  }

  router.openapi(
    createRoute({
      method: "get",
      path: "/auth/passkey/generate-authenticate-options",
      tags: ["Auth & Members"],
      summary: "获取 WebAuthn Passkey 免密登录挑战（GET）",
      request: {
        query: z.object({ username: z.string().trim().max(128).optional() }),
      },
      responses: {
        ...openApiErrorResponses,
        200: {
          description: "WebAuthn PublicKeyCredentialRequestOptionsJSON",
          content: {
            "application/json": { schema: apiSuccessSchema(z.record(z.unknown())) },
          },
        },
      },
    }),
    async (c) => {
      const { username } = c.req.valid("query");
      return handleGenerateAuthenticateOptions(c, username);
    },
  );

  router.openapi(
    createRoute({
      method: "post",
      path: "/auth/passkey/generate-authenticate-options",
      tags: ["Auth & Members"],
      summary: "获取 WebAuthn Passkey 免密登录挑战（POST 兼容端点）",
      request: {
        body: {
          required: false,
          content: {
            "application/json": {
              schema: z.object({ username: z.string().trim().max(128).optional() }).optional(),
            },
          },
        },
      },
      responses: {
        ...openApiErrorResponses,
        200: {
          description: "WebAuthn PublicKeyCredentialRequestOptionsJSON",
          content: {
            "application/json": { schema: apiSuccessSchema(z.record(z.unknown())) },
          },
        },
      },
    }),
    async (c) => {
      return handleGenerateAuthenticateOptions(c, c.req.valid("json")?.username);
    },
  );

  // 6. 验证 Passkey 登录断言并建立会话
  router.openapi(
    createRoute({
      method: "post",
      path: "/auth/passkey/verify-authentication",
      tags: ["Auth & Members"],
      summary: "校验 WebAuthn Passkey 登录断言并签发会话",
      request: {
        body: {
          required: true,
          content: {
            "application/json": {
              schema: z.object({
                response: z
                  .object({
                    id: z.string(),
                    rawId: z.string(),
                    type: z.literal("public-key"),
                    clientExtensionResults: z.object({}).passthrough(),
                    response: z.object({
                      clientDataJSON: z.string(),
                      authenticatorData: z.string(),
                      signature: z.string(),
                      userHandle: z.string().optional(),
                    }),
                  })
                  .passthrough(),
              }),
            },
          },
        },
      },
      responses: {
        200: {
          description: "Passkey 验证通过并建立会话",
          content: {
            "application/json": { schema: apiSuccessSchema(CurrentUserDtoSchema) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const { response } = c.req.valid("json");
      const result = await authResult(
        c,
        c.get("auth").api.verifyPasskeyAuthentication({
          headers: authHeaders(c, { allowPasskeyChallenge: true }),
          body: { response },
          returnHeaders: true,
        }),
      );
      const dto = await buildCurrentUserDto(c.get("db"), result.user.id);
      return ok(c, dto);
    },
  );

  // 7. 已登录成员获取 Passkey 设备绑定挑战（严格要求已登录活跃成员）
  async function handleGenerateRegisterOptions(c: Context<ApiEnv>) {
    const user = requireAuthUser(c);
    await cleanup(c.get("db"));
    const options = await authResult(
      c,
      c.get("auth").api.generatePasskeyRegistrationOptions({
        headers: authHeaders(c),
        query: { name: user.username },
        returnHeaders: true,
      }),
    );
    return ok(c, { ...options } as Record<string, unknown>);
  }

  router.openapi(
    createRoute({
      method: "get",
      path: "/auth/passkey/generate-register-options",
      tags: ["Auth & Members"],
      summary: "获取当前已登录成员绑定 Passkey 设备挑战（GET）",
      responses: {
        200: {
          description: "WebAuthn PublicKeyCredentialCreationOptionsJSON",
          content: {
            "application/json": { schema: apiSuccessSchema(z.record(z.unknown())) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => handleGenerateRegisterOptions(c),
  );

  router.openapi(
    createRoute({
      method: "post",
      path: "/auth/passkey/generate-register-options",
      tags: ["Auth & Members"],
      summary: "获取当前已登录成员绑定 Passkey 设备挑战（POST 兼容端点）",
      responses: {
        200: {
          description: "WebAuthn PublicKeyCredentialCreationOptionsJSON",
          content: {
            "application/json": { schema: apiSuccessSchema(z.record(z.unknown())) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => handleGenerateRegisterOptions(c),
  );

  // 8. 登记新 Passkey 设备公钥（严格要求已登录活跃成员）
  router.openapi(
    createRoute({
      method: "post",
      path: "/auth/passkey/verify-registration",
      tags: ["Auth & Members"],
      summary: "完成当前已登录成员的 Passkey 生物识别设备登记",
      request: {
        body: {
          required: true,
          content: {
            "application/json": {
              schema: z.object({
                name: z.string().trim().min(1).max(120).optional(),
                response: z.record(z.unknown()),
              }),
            },
          },
        },
      },
      responses: {
        201: {
          description: "Passkey 绑定成功",
          content: {
            "application/json": { schema: apiSuccessSchema(PasskeyDeviceDtoSchema) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const { name, response } = c.req.valid("json");
      const inserted = await authResult(
        c,
        c.get("auth").api.verifyPasskeyRegistration({
          headers: authHeaders(c, { allowPasskeyChallenge: true }),
          body: { name: name ?? "生物识别通行密钥", response },
          returnHeaders: true,
        }),
        "VALIDATION_FAILED",
      );
      return ok(
        c,
        {
          id: inserted.id,
          name: inserted.name ?? "生物识别通行密钥",
          deviceType: inserted.deviceType,
          backedUp: inserted.backedUp,
          createdAt: inserted.createdAt.toISOString(),
        },
        201,
      );
    },
  );

  // 9. 解绑本人 Passkey 设备
  router.openapi(
    createRoute({
      method: "delete",
      path: "/auth/passkey/{passkeyId}",
      tags: ["Auth & Members"],
      summary: "移除本人已绑定的 Passkey 设备",
      request: {
        params: z.object({ passkeyId: z.string().uuid() }),
      },
      responses: {
        200: {
          description: "移除成功",
          content: {
            "application/json": {
              schema: apiSuccessSchema(z.object({ deleted: z.literal(true) })),
            },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const { passkeyId } = c.req.valid("param");
      const deleted = await c
        .get("db")
        .delete(schema.passkeys)
        .where(and(eq(schema.passkeys.id, passkeyId), eq(schema.passkeys.userId, user.id)))
        .returning({ id: schema.passkeys.id });

      if (deleted.length === 0) {
        throw new AppException("RESOURCE_NOT_FOUND", "未找到该 Passkey 设备记录");
      }
      return ok(c, { deleted: true as const });
    },
  );

  // 10. 活跃成员名录（供小程序选人组件直接复用）
  router.openapi(
    createRoute({
      method: "get",
      path: "/members",
      tags: ["Auth & Members"],
      summary: "获取全部活跃成员简表",
      responses: {
        200: {
          description: "成员列表",
          content: {
            "application/json": {
              schema: apiSuccessSchema(z.array(MemberSummarySchema)),
            },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      requireAuthUser(c);
      const rows = await c
        .get("db")
        .select({
          id: schema.users.id,
          username: schema.users.username,
          displayName: schema.users.displayName,
          role: schema.users.role,
          validAvatarFileId: schema.files.id,
        })
        .from(schema.users)
        .leftJoin(schema.files, eq(schema.users.avatarFileId, schema.files.id))
        .where(eq(schema.users.isActive, true))
        .orderBy(asc(schema.users.createdAt));

      return ok(
        c,
        rows.map((r) => ({
          id: r.id,
          username: r.username,
          displayName: r.displayName,
          avatarUrl: avatarUrlFromValidFileId(r.validAvatarFileId),
          role: r.role,
        })),
      );
    },
  );

  // 11. 修改本人资料或密码
  router.openapi(
    createRoute({
      method: "patch",
      path: "/members/me",
      tags: ["Auth & Members"],
      summary: "修改本人显示名称、头像文件或登录密码",
      request: {
        body: {
          required: true,
          content: {
            "application/json": { schema: UpdateProfileRequestSchema },
          },
        },
      },
      responses: {
        200: {
          description: "更新后的当前成员资料",
          content: {
            "application/json": { schema: apiSuccessSchema(CurrentUserDtoSchema) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const session = c.get("session");
      const db = c.get("db");
      const body = c.req.valid("json");

      if (body.avatarFileId) {
        const [avatarFile] = await db
          .select()
          .from(schema.files)
          .where(eq(schema.files.id, body.avatarFileId))
          .limit(1);

        if (!avatarFile) {
          throw new AppException("RESOURCE_NOT_FOUND", "所选头像文件不存在");
        }
        if (avatarFile.appSlug !== "shell" || avatarFile.uploaderId !== user.id)
          throw new AppException("FORBIDDEN_ROLE", "仅能使用本人上传的账户图片");
        if (!avatarFile.mimeType.startsWith("image/")) {
          throw new AppException("VALIDATION_FAILED", "头像文件必须为图片格式");
        }
      }

      if (body.newPassword && body.currentPassword) {
        c.get("limits").passwordChangeLimiter.consume(`pwd:${user.id}`);
        if (
          body.newPassword === body.currentPassword ||
          !strongPassword(
            body.newPassword,
            user.username,
            body.displayName ?? user.displayName,
            c.get("config").appName,
          )
        )
          throw new AppException("VALIDATION_FAILED", "请设置与旧密码不同且更难猜的新密码");
        const [cred] = await db
          .select()
          .from(schema.accounts)
          .where(
            and(eq(schema.accounts.userId, user.id), eq(schema.accounts.providerId, "credential")),
          )
          .limit(1);

        if (!cred?.passwordHash) {
          throw new AppException("AUTH_REQUIRED", "当前账号尚未配置密码凭证");
        }
        const matches = await verifyPasswordArgon2id(body.currentPassword, cred.passwordHash);
        if (!matches) {
          throw new AppException("FORBIDDEN_ROLE", "当前密码输入不正确");
        }

        const newHash = await hashPasswordArgon2id(body.newPassword);
        await db
          .update(schema.accounts)
          .set({ passwordHash: newHash, updatedAt: new Date() })
          .where(eq(schema.accounts.id, cred.id));

        // 清理除当前会话外的旧会话
        if (session) {
          await db
            .delete(schema.sessions)
            .where(
              and(eq(schema.sessions.userId, user.id), sql`${schema.sessions.id} <> ${session.id}`),
            );
        }
      }

      const updateFields: Partial<typeof schema.users.$inferInsert> = {
        updatedAt: new Date(),
      };
      if (body.displayName !== undefined) {
        updateFields.displayName = body.displayName.trim();
      }
      if (body.avatarFileId !== undefined) {
        updateFields.avatarFileId = body.avatarFileId;
      }

      await db.update(schema.users).set(updateFields).where(eq(schema.users.id, user.id));
      const dto = await buildCurrentUserDto(db, user.id);
      return ok(c, dto);
    },
  );

  // 12. 管理员生成邀请码
  router.openapi(
    createRoute({
      method: "post",
      path: "/invites",
      tags: ["Auth & Members"],
      summary: "生成邀请码（仅 admin 可用）",
      request: {
        body: {
          required: true,
          content: {
            "application/json": { schema: CreateInviteRequestSchema },
          },
        },
      },
      responses: {
        201: {
          description: "新生成的邀请码详情",
          content: {
            "application/json": { schema: apiSuccessSchema(InviteCodeDtoSchema) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const admin = requireAdminUser(c);
      const db = c.get("db");
      const body = c.req.valid("json");
      const code = generateInviteCodeString();
      const expiresAt = new Date(Date.now() + body.expiresInHours * 3600 * 1000);

      const [created] = await db
        .insert(schema.inviteCodes)
        .values({
          code,
          note: body.note?.trim() || null,
          createdBy: admin.id,
          maxUses: body.maxUses,
          usedCount: 0,
          expiresAt,
        })
        .returning();

      if (!created) {
        throw new AppException("INTERNAL_ERROR", "创建邀请码失败");
      }

      const [avatarCheck] = admin.avatarFileId
        ? await db
            .select({ id: schema.files.id })
            .from(schema.files)
            .where(eq(schema.files.id, admin.avatarFileId))
            .limit(1)
        : [];

      return ok(
        c,
        {
          id: created.id,
          code: created.code,
          note: created.note,
          createdBy: {
            id: admin.id,
            displayName: admin.displayName,
            avatarUrl: avatarUrlFromValidFileId(avatarCheck?.id),
          },
          maxUses: created.maxUses,
          usedCount: created.usedCount,
          expiresAt: created.expiresAt.toISOString(),
          revokedAt: null,
          createdAt: created.createdAt.toISOString(),
          isUsable: true,
        },
        201,
      );
    },
  );

  // 13. 管理员查询邀请码列表
  router.openapi(
    createRoute({
      method: "get",
      path: "/invites",
      tags: ["Auth & Members"],
      summary: "查看全部邀请码及核销状态（仅 admin 可用）",
      responses: {
        200: {
          description: "邀请码列表",
          content: {
            "application/json": {
              schema: apiSuccessSchema(z.array(InviteCodeDtoSchema)),
            },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      requireAdminUser(c);
      const db = c.get("db");
      const now = Date.now();
      const rows = await db
        .select({
          invite: schema.inviteCodes,
          creatorId: schema.users.id,
          creatorName: schema.users.displayName,
          creatorValidAvatarId: schema.files.id,
        })
        .from(schema.inviteCodes)
        .innerJoin(schema.users, eq(schema.inviteCodes.createdBy, schema.users.id))
        .leftJoin(schema.files, eq(schema.users.avatarFileId, schema.files.id))
        .orderBy(desc(schema.inviteCodes.createdAt));

      return ok(
        c,
        rows.map((r) => ({
          id: r.invite.id,
          code: r.invite.code,
          note: r.invite.note,
          createdBy: {
            id: r.creatorId,
            displayName: r.creatorName,
            avatarUrl: avatarUrlFromValidFileId(r.creatorValidAvatarId),
          },
          maxUses: r.invite.maxUses,
          usedCount: r.invite.usedCount,
          expiresAt: r.invite.expiresAt.toISOString(),
          revokedAt: r.invite.revokedAt ? r.invite.revokedAt.toISOString() : null,
          createdAt: r.invite.createdAt.toISOString(),
          isUsable:
            r.invite.revokedAt === null &&
            r.invite.expiresAt.getTime() > now &&
            r.invite.usedCount < r.invite.maxUses,
        })),
      );
    },
  );

  // 14. 管理员立即作废指定邀请码
  router.openapi(
    createRoute({
      method: "delete",
      path: "/invites/{id}",
      tags: ["Auth & Members"],
      summary: "立即作废指定邀请码（仅 admin 可用）",
      request: {
        params: z.object({ id: z.string().uuid() }),
      },
      responses: {
        200: {
          description: "作废成功",
          content: {
            "application/json": {
              schema: apiSuccessSchema(z.object({ revoked: z.literal(true) })),
            },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      requireAdminUser(c);
      const { id } = c.req.valid("param");
      const updated = await c
        .get("db")
        .update(schema.inviteCodes)
        .set({ revokedAt: new Date() })
        .where(eq(schema.inviteCodes.id, id))
        .returning({ id: schema.inviteCodes.id });

      if (updated.length === 0) {
        throw new AppException("RESOURCE_NOT_FOUND", "未找到该邀请码");
      }
      return ok(c, { revoked: true as const });
    },
  );

  return router;
}
