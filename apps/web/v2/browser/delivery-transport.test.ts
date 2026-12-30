// @vitest-environment node
import { afterEach, expect, it, vi } from "vitest";

afterEach(() => vi.unstubAllGlobals());

async function fixture() {
  vi.stubGlobal("location", { href: "https://example.invalid/worker/backend.js" });
  const { Hotel, DeliveryTransportLost } = await import("./transport");
  const fake = vi.fn<typeof fetch>();
  vi.stubGlobal("fetch", fake);
  const hotel = new Hotel("a".repeat(43), () => {});
  const controller = new AbortController();
  const rpc = (action = "send") =>
    hotel.rpc(
      "sealed",
      { sealed: { action } },
      controller.signal,
      crypto.randomUUID(),
      "b".repeat(43),
    );
  return { rpc, fake, controller, DeliveryTransportLost };
}

it("recognizes explicit MLS conflict details only on a real 409 submit response", async () => {
  const { fake, controller } = await fixture();
  const { Hotel, MlsConflict } = await import("./transport");
  const hotel = new Hotel("a".repeat(43), () => {});
  const rpc = (command = "mlsSubmitCommit") =>
    hotel.rpc(
      command,
      { mls: { deviceId: crypto.randomUUID() } },
      controller.signal,
      crypto.randomUUID(),
      "b".repeat(43),
    );
  const conflict = {
    error: "MLS_EPOCH_CONFLICT",
    currentEpoch: 1,
    missingCommits: [
      {
        actorDevice: crypto.randomUUID(),
        epoch: 1,
        commitB64: "winner",
        treeHash: "ab".repeat(32),
      },
    ],
  };
  for (const status of [400, 403, 502]) {
    fake.mockResolvedValueOnce(Response.json(conflict, { status }));
    await expect(rpc()).rejects.not.toBeInstanceOf(MlsConflict);
  }
  fake.mockResolvedValueOnce(Response.json({ error: "ROSTER_CHANGED" }, { status: 409 }));
  await expect(rpc()).rejects.not.toBeInstanceOf(MlsConflict);
  fake.mockResolvedValueOnce(Response.json(conflict, { status: 409 }));
  await expect(rpc("mlsFetchCommits")).rejects.not.toBeInstanceOf(MlsConflict);
  fake.mockResolvedValueOnce(Response.json(conflict, { status: 409 }));
  const caught = await rpc().catch((e: unknown) => e);
  expect(caught).toBeInstanceOf(MlsConflict);
  expect(caught).toMatchObject({ result: conflict, ...conflict });
});

it("marks interrupted sends only at the real transport boundary", async () => {
  const { rpc, fake, DeliveryTransportLost } = await fixture();
  for (const failure of [
    new TypeError("fetch interrupted"),
    new DOMException("timeout", "TimeoutError"),
  ]) {
    fake.mockRejectedValueOnce(failure);
    await expect(rpc()).rejects.toBeInstanceOf(DeliveryTransportLost);
    fake.mockRejectedValueOnce(failure);
    await expect(rpc("status")).rejects.not.toBeInstanceOf(DeliveryTransportLost);
  }
  const broken = {
    ok: true,
    json: async () => {
      throw new TypeError("stream interrupted");
    },
  } as unknown as Response;
  fake.mockResolvedValueOnce(broken);
  await expect(rpc()).rejects.toBeInstanceOf(DeliveryTransportLost);
});

it("distinguishes a timeout while reading the successful response from a cancellation", async () => {
  const { rpc, fake, controller, DeliveryTransportLost } = await fixture();
  const timeout = new AbortController();
  const timer = vi.spyOn(AbortSignal, "timeout").mockReturnValue(timeout.signal);
  try {
    for (const abort of [timeout, controller]) {
      fake.mockResolvedValueOnce({
        ok: true,
        json: async () => {
          abort.abort();
          throw new DOMException("interrupted", "AbortError");
        },
      } as unknown as Response);
      if (abort === timeout) await expect(rpc()).rejects.toBeInstanceOf(DeliveryTransportLost);
      else await expect(rpc()).rejects.not.toBeInstanceOf(DeliveryTransportLost);
    }
    expect(timer).toHaveBeenCalledWith(60000);
  } finally {
    timer.mockRestore();
  }
});

it("never treats HTTP errors, bad JSON, or cancellation as lost receipts", async () => {
  const { rpc, fake, controller, DeliveryTransportLost } = await fixture();
  for (const status of [400, 401, 403, 408, 409, 502, 503]) {
    fake.mockResolvedValueOnce(Response.json({ error: "DELIVERY_TRANSPORT_LOST" }, { status }));
    await expect(rpc()).rejects.toThrow("REQUEST_FAILED");
    fake.mockResolvedValueOnce(new Response("denied", { status }));
    await expect(rpc()).rejects.not.toBeInstanceOf(DeliveryTransportLost);
  }
  fake.mockResolvedValueOnce(new Response("{"));
  await expect(rpc()).rejects.toThrow("INVALID_RESPONSE");
  fake.mockImplementationOnce(async () => {
    controller.abort();
    throw new TypeError("cancelled");
  });
  await expect(rpc()).rejects.not.toBeInstanceOf(DeliveryTransportLost);
});
