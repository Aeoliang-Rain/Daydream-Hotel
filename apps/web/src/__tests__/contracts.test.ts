import {
  type DeactivateUserResult,
  GuestErrorPayloadSchema,
  GuestInitSchema,
  GuestRequestSchema,
  type IdpRevocationReceipt,
  KvKeySchema,
  type MiniAppPermissions,
  MiniAppPluginManifestSchema,
  ReplySchema,
  deriveCapabilities,
} from "@daydream/contracts";
import { DaydreamError, PROTOCOL_VERSION, SDK_VERSION, isDaydreamError } from "@daydream/sdk";
import { guestTheme, validateGuestTheme } from "@daydream/ui";
import { expect, it } from "vitest";
it("requires verified identity and repository receipts for a completed operation", () => {
  const binding = {
    opId: "op",
    instanceId: "instance",
    userId: "user",
    targetUserEpoch: "9007199254740993",
  };
  const idpReceipt: IdpRevocationReceipt = {
    ...binding,
    oidcIssuer: "https://auth.example.test/auth/v1/",
    oidcSubject: "subject",
    revocationMethod: "admin_disable_and_revoke_all_user_sessions_and_tokens",
    userDisabledInIdp: true,
    activeSessionsCount: 0,
    activeRefreshTokensCount: 0,
    verifiedAt: "2026-01-01T00:00:00Z",
  };
  const complete = {
    ...binding,
    completed: true,
    status: "disabled",
    globalRevocationSeq: "9007199254740994",
    coordinationState: "completed",
    ackedNodeIds: ["a", "b"],
    idpReceipt,
    forgeReceipt: {
      ...binding,
      revokedWebSessions: 1,
      revokedAccessTokens: 2,
      revokedOAuthGrants: 0,
      cancelledPendingBuilds: 1,
      revokedShortGitCredentials: 1,
      verifiedRemainingActiveCount: 0,
    },
  } satisfies DeactivateUserResult;
  const pending: DeactivateUserResult = {
    ...complete,
    completed: false,
    coordinationState: "pending_node_or_idp_ack",
    idpReceipt: null,
  };
  expect(pending.completed).toBe(false);
  expect(complete.idpReceipt.targetUserEpoch).toBe("9007199254740993");
  const accept = (v: DeactivateUserResult) => v;
  // @ts-expect-error Unverified identity
  accept({ ...complete, idpReceipt: null });
  // @ts-expect-error Unverified repository
  accept({ ...complete, forgeReceipt: null });
  // @ts-expect-error The identity issuer still has active refresh tokens
  accept({ ...complete, idpReceipt: { ...idpReceipt, activeRefreshTokensCount: 1 } });
  accept({
    ...complete,
    // @ts-expect-error The repository still has active sessions
    forgeReceipt: { ...complete.forgeReceipt, verifiedRemainingActiveCount: 1 },
  });
});
it("only accepts the named Fluent tokens and values of the selected theme", () => {
  for (const mode of ["light", "dark", "highContrast"] as const) {
    const value = guestTheme(mode);
    expect(validateGuestTheme(value)).toEqual(value);
    expect(() =>
      validateGuestTheme({ ...value, tokens: { ...value.tokens, unexpected: "value" } }),
    ).toThrow();
    expect(() =>
      validateGuestTheme({ ...value, tokens: { ...value.tokens, shadow4: "url(example)" } }),
    ).toThrow();
  }
});
it("enforces Protocol v2 guest envelopes, structured errors and KV key rules", () => {
  expect(SDK_VERSION).toBe("2.0.0");
  expect(PROTOCOL_VERSION).toBe(2);
  const retryable = new DaydreamError("RATE_LIMITED", "slow down");
  expect(isDaydreamError(retryable)).toBe(true);
  expect(retryable.retryable).toBe(true);
  expect(new DaydreamError("VALIDATION_FAILED", "bad").retryable).toBe(false);
  expect(isDaydreamError(new Error("plain"))).toBe(false);
  const init = {
    type: "init",
    protocol: 2,
    sdkVersion: "2.0.0",
    app: {
      slug: "demo-app",
      name: "Demo",
      version: "1.0.0",
      displayMode: "standard",
      accentPreset: "amber",
      category: "Tools",
    },
    user: {
      id: "11111111-1111-4111-8111-111111111111",
      username: "member",
      displayName: "Member",
      avatarUrl: null,
      role: "member",
      avatarFileId: null,
      createdAt: "2026-01-01T00:00:00.000Z",
      passkeys: [],
    },
    env: { formFactor: "mobile" },
    launch: { state: { page: 1 } },
    capabilities: ["kv.storage", "net.egress"],
    limits: {},
    code: "export default function App(){return null}",
    css: "",
    theme: guestTheme("light"),
  };
  expect(GuestInitSchema.safeParse(init).success).toBe(true);
  expect(GuestInitSchema.safeParse({ ...init, protocol: 1 }).success).toBe(false);
  expect(GuestInitSchema.safeParse({ ...init, extra: true }).success).toBe(false);
  expect(GuestInitSchema.safeParse({ ...init, env: { formFactor: "watch" } }).success).toBe(false);
  expect(
    GuestRequestSchema.safeParse({
      type: "request",
      id: 1,
      op: "social.requestShareCard",
      args: { title: "Title", summary: "Summary" },
    }).success,
  ).toBe(true);
  expect(
    GuestRequestSchema.safeParse({ type: "request", id: 1, op: "drawer", args: {} }).success,
  ).toBe(false);
  expect(
    GuestRequestSchema.safeParse({
      type: "request",
      id: 2,
      op: "kv.set",
      args: { key: "pref", body: { scope: "shared", value: 1, ifAbsent: true } },
    }).success,
  ).toBe(true);
  expect(
    ReplySchema.safeParse({
      type: "error",
      id: 1,
      error: { code: "NET_CONSENT_REVOKED", message: "revoked", status: 403 },
    }).success,
  ).toBe(true);
  expect(ReplySchema.safeParse({ type: "result", id: 1, data: { ok: true } }).success).toBe(true);
  expect(
    GuestErrorPayloadSchema.safeParse({ code: "SANDBOX_RESET", message: "reset", status: 409 })
      .success,
  ).toBe(true);
  expect(GuestErrorPayloadSchema.safeParse({ code: "UNKNOWN", message: "bad" }).success).toBe(
    false,
  );
  expect(KvKeySchema.safeParse("pref.key").success).toBe(true);
  expect(KvKeySchema.safeParse(".").success).toBe(false);
  expect(KvKeySchema.safeParse("..").success).toBe(false);
  const permissions: MiniAppPermissions = {
    kv: true,
    net: {
      endpoints: [
        {
          id: "vendor",
          origin: "https://api.vendor.test",
          paths: ["/v1/"],
          methods: ["GET"],
          purpose: "Fetch vendor data",
          sends: ["none"],
          receives: ["json"],
        },
      ],
    },
  };
  expect(deriveCapabilities(permissions).required).toEqual(["kv.storage", "net.egress"]);
  const manifest = MiniAppPluginManifestSchema.parse({
    slug: "demo-app",
    roomCode: "abc",
    name: "Demo",
    description: "Demo app",
    author: "Tester",
    category: "Tools",
    accentPreset: "amber",
    icon: "Box",
    version: "1.0.0",
  });
  expect(manifest.roomCode).toBe("ABC");
  expect(manifest.sdk).toBe(">=2.0.0 <3.0.0");
  expect(manifest.wasiVersion).toBe("none");
  expect(manifest.permissions).toEqual({});
  expect(manifest.displayMode).toBe("standard");
});
