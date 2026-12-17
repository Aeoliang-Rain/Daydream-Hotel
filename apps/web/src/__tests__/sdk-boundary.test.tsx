import * as sdk from "@daydream/sdk";
import { DaydreamError, isDaydreamError } from "@daydream/sdk";
import * as sdkReact from "@daydream/sdk/react";
import { useCapabilities, useEnv, useKV, useLaunch, useNet } from "@daydream/sdk/react";
import * as sdkTesting from "@daydream/sdk/testing";
import { type MockHost, MockHostProvider, createMockHost } from "@daydream/sdk/testing";
import { cleanup, renderHook, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it } from "vitest";

afterEach(() => {
  cleanup();
});

function wrap(host: MockHost) {
  return function Wrapper({ children }: { children: ReactNode }) {
    return <MockHostProvider host={host}>{children}</MockHostProvider>;
  };
}

const hostApiNames = [
  "MiniAppHostContainer",
  "MiniAppScopeProvider",
  "apiFetch",
  "bindNativeHost",
  "clearLocalSession",
  "configureDaydreamSdk",
  "createSocialActions",
  "setGuestRpc",
  "useMiniAppCollection",
  "useMiniAppKV",
  "useSocialActions",
];

describe("SDK 2.0 public boundary", () => {
  it("exposes only documented guest runtime entries and no host controls", () => {
    expect(sdk.SDK_VERSION).toBe("3.1.0");
    expect(sdk.PROTOCOL_VERSION).toBe(3);
    for (const name of hostApiNames) {
      expect((sdk as unknown as Record<string, unknown>)[name]).toBeUndefined();
      expect((sdkReact as unknown as Record<string, unknown>)[name]).toBeUndefined();
    }
    expect((sdk as unknown as Record<string, unknown>).useFileUpload).toBeUndefined();
    for (const name of [
      "AuthenticatedImage",
      "useAuthenticatedAsset",
      "useBeforeUnmount",
      "useCapabilities",
      "useCollection",
      "useCollectionCount",
      "useCommand",
      "useCurrentUser",
      "useEnv",
      "useFilePicker",
      "useFileUpload",
      "useHost",
      "useKV",
      "useLaunch",
      "useMembers",
      "useNet",
      "useRecord",
      "useSafeArea",
      "useSocial",
      "useTheme",
      "useVisibility",
    ])
      expect(typeof (sdkReact as unknown as Record<string, unknown>)[name]).toBe("function");
    expect(typeof sdkTesting.createMockHost).toBe("function");
    expect(typeof sdkTesting.MockHostProvider).toBe("function");
  });

  it("derives useKV scope and launch/environment from the host, not caller overrides", async () => {
    const host = createMockHost({
      app: { slug: "probe" },
      user: {
        id: "11111111-1111-4111-8111-111111111111",
        username: "tester",
        displayName: "Tester",
      },
      env: { formFactor: "tablet" },
      launch: { state: { page: 7 } },
      capabilities: ["kv.storage", "net.egress"],
      kv: { user: { "stored-key": "saved" } },
    });
    const { result, unmount } = renderHook(
      () => {
        const kvOptions = { defaultValue: "fallback", appSlug: "other" };
        const kvState = useKV<string>("stored-key", kvOptions);
        const envState = useEnv();
        const launchState = useLaunch();
        const capabilities = useCapabilities();
        return { kvState, envState, launchState, capabilities };
      },
      { wrapper: wrap(host) },
    );
    await waitFor(() => expect(result.current.kvState.isLoading).toBe(false));
    expect(result.current.kvState.value).toBe("saved");
    expect(result.current.kvState.version).toBe(1);
    expect(result.current.envState.formFactor).toBe("tablet");
    expect(result.current.launchState).toEqual({ state: { page: 7 } });
    expect(result.current.capabilities).toEqual(["kv.storage", "net.egress"]);
    const saved = await result.current.kvState.setValue("updated");
    expect(saved.version).toBe(2);
    expect(saved.value).toBe("updated");
    expect(host.kv.getStored("user", "stored-key")?.value).toBe("updated");
    expect(host.kv.getStored("user", "stored-key")?.version).toBe(2);
    const kvSetCalls = host.requests.filter((request) => request.op === "kv.set");
    expect(kvSetCalls).toHaveLength(1);
    const kvSetCall = kvSetCalls[0];
    expect(kvSetCall).toBeDefined();
    expect(kvSetCall?.args).toEqual({
      key: "stored-key",
      body: { scope: "user", value: "updated" },
    });
    expect((kvSetCall?.args as { appSlug?: string } | undefined)?.appSlug).toBeUndefined();
    unmount();
  });

  it("propagates validation and CAS failures as DaydreamError", async () => {
    const invalidHost = createMockHost({ app: { slug: "probe" } });
    const invalid = renderHook(() => useKV<number>(".", { defaultValue: 0 }), {
      wrapper: wrap(invalidHost),
    });
    await waitFor(() => expect(invalid.result.current.error).toBeTruthy());
    expect(isDaydreamError(invalid.result.current.error)).toBe(true);
    expect(invalid.result.current.error).toBeInstanceOf(DaydreamError);
    expect(invalid.result.current.error?.code).toBe("VALIDATION_FAILED");
    expect(invalid.result.current.error?.status).toBe(400);
    invalid.unmount();

    const host = createMockHost({
      app: { slug: "probe" },
      kv: { user: { count: 1 } },
    });
    const { result, unmount } = renderHook(
      () => useKV<number>("count", { defaultValue: 0, useCas: true }),
      { wrapper: wrap(host) },
    );
    await waitFor(() => expect(result.current.value).toBe(1));
    await waitFor(() => expect(result.current.version).toBe(1));
    const first = await result.current.setValue(2);
    expect(first.version).toBe(2);
    await waitFor(() => expect(result.current.version).toBe(2));
    host.kv.setStored("user", "count", 99, 5);
    await expect(result.current.setValue(3)).rejects.toMatchObject({
      code: "CONFLICT_VERSION",
      status: 409,
    });
    await waitFor(() => expect(result.current.error?.code).toBe("CONFLICT_VERSION"));
    expect(isDaydreamError(result.current.error)).toBe(true);
    await waitFor(() => expect(result.current.value).toBe(99));
    await waitFor(() => expect(result.current.version).toBe(5));
    unmount();
  });

  it("propagates network consent requirement and revocation errors", async () => {
    const endpoint = {
      id: "vendor",
      origin: "https://api.vendor.test",
      paths: ["/v1/"],
      methods: ["GET"],
    };
    const host = createMockHost({
      app: { slug: "probe" },
      limits: {
        maxNetRequestBytes: 65536,
        maxNetResponseBytes: 65536,
        maxNetTimeoutMs: 5000,
      },
      net: {
        endpoints: [endpoint],
        approve: true,
        handler: () => ({
          status: 200,
          headers: { "content-type": "text/plain" },
          text: "ok",
        }),
      },
    });
    const { result, unmount } = renderHook(() => useNet(), { wrapper: wrap(host) });
    await waitFor(() => expect(result.current.isLoading).toBe(false));
    expect(result.current.granted).toBe(false);
    await expect(result.current.request("https://api.vendor.test/v1/data")).rejects.toMatchObject({
      code: "NET_CONSENT_REQUIRED",
      status: 403,
    });
    expect(await result.current.requestAccess()).toBe(true);
    await waitFor(() => expect(result.current.granted).toBe(true));
    const response = await result.current.request("https://api.vendor.test/v1/data");
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("ok");
    host.net.revoke();
    let revoked: unknown;
    try {
      await result.current.request("https://api.vendor.test/v1/data");
    } catch (error) {
      revoked = error;
    }
    expect(isDaydreamError(revoked)).toBe(true);
    expect((revoked as DaydreamError).code).toBe("NET_CONSENT_REVOKED");
    expect((revoked as DaydreamError).status).toBe(403);
    unmount();
  });
});
