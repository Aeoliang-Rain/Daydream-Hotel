import type { DeactivateUserResult, IdpRevocationReceipt } from "@daydream/contracts";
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
