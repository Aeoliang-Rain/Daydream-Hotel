// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { rpc as sdkRpc } from "../../../platform/sdk/src/client";
import { post } from "./connection";

function mockResponse(status: number, body: string) {
  return new Response(body, {
    status,
    headers: { "content-type": "application/json" },
  });
}

describe("connection post() and SDK rpc() JSON primitive and empty-body handling", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("preserves JSON null and string primitives for native /client/device status and attest", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    fetchSpy.mockResolvedValueOnce(mockResponse(200, "null"));
    const status = await post("device", { op: "status" });
    expect(status).toBeNull();

    fetchSpy.mockResolvedValueOnce(mockResponse(200, '"Ed25519SigBase64=="'));
    const sig = await post("device", { op: "attest" });
    expect(sig).toBe("Ed25519SigBase64==");

    fetchSpy.mockResolvedValueOnce(mockResponse(200, "null"));
    const sdkNull = await sdkRpc<null>("noop");
    expect(sdkNull).toBeNull();

    fetchSpy.mockResolvedValueOnce(mockResponse(200, '"ok-token"'));
    const sdkStr = await sdkRpc<string>("noop");
    expect(sdkStr).toBe("ok-token");
  });

  it("maps empty-body 408/502/503 without SyntaxError and rejects empty 200", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    fetchSpy.mockResolvedValueOnce(mockResponse(408, ""));
    await expect(post("rpc", { command: "me" })).rejects.toThrow("REQUEST_TIMEOUT");

    fetchSpy.mockResolvedValueOnce(mockResponse(502, ""));
    await expect(post("rpc", { command: "me" })).rejects.toThrow("UPSTREAM_UNAVAILABLE");

    fetchSpy.mockResolvedValueOnce(mockResponse(503, "<html>Service Unavailable</html>"));
    await expect(sdkRpc("me")).rejects.toThrow("UPSTREAM_UNAVAILABLE");

    fetchSpy.mockResolvedValueOnce(mockResponse(200, ""));
    await expect(post("device", { op: "status" })).rejects.toThrow("INVALID_RESPONSE");

    fetchSpy.mockResolvedValueOnce(
      mockResponse(
        409,
        JSON.stringify({ error: "MLS_EPOCH_CONFLICT", currentEpoch: 4, missingCommits: [3, 4] }),
      ),
    );
    await expect(post("rpc", { command: "mlsCommit" })).rejects.toMatchObject({
      message: "MLS_EPOCH_CONFLICT",
      currentEpoch: 4,
      missingCommits: [3, 4],
    });
  });
});
