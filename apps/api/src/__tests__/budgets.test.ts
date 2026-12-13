import { Readable } from "node:stream";
import { LoginRequestSchema, UpdateProfileRequestSchema } from "@daydream/contracts";
import { checkPasswordBounds, strongPassword } from "@daydream/contracts/password-policy";
import sharp from "sharp";
import { describe, expect, it } from "vitest";
import { assertValidConfig, loadConfig } from "../config.js";
import { createLimiters } from "../middlewares/rate-limit.js";
import { UploadAdmissionGate, downloadStream, transcode } from "../modules/files/index.js";

function gif(n: number, size = 1) {
  const header = Buffer.from("47494638396101000100800000000000ffffff", "hex");
  header.writeUInt16LE(size, 6);
  header.writeUInt16LE(size, 8);
  return Buffer.concat([
    header,
    ...Array.from({ length: n }, (_, i) =>
      Buffer.from(`21f904000a0000002c0000000001000100000202${i % 2 ? "4c" : "44"}0100`, "hex"),
    ),
    Buffer.from([59]),
  ]);
}
describe("resource budgets", () => {
  it.each([1, 2, 59, 60, 61])(
    "preserves GIF and WebP frame count or rejects before encoding (%i)",
    async (n) => {
      const raw = gif(n);
      const webp = await sharp(raw, { animated: true }).webp().toBuffer();
      for (const bytes of [raw, webp]) {
        expect((await sharp(bytes).metadata()).pages ?? 1).toBe(n);
        if (n > 60) await expect(transcode(bytes)).rejects.toMatchObject({ status: 400 });
        else expect((await sharp((await transcode(bytes)).data).metadata()).pages ?? 1).toBe(n);
      }
    },
  );
  it("checks cumulative pixels, damaged inputs and stills", async () => {
    for (const bytes of [gif(60, 800), Buffer.from("GIF89a")])
      await expect(transcode(bytes)).rejects.toMatchObject({ status: 400 });
    for (const format of ["jpeg", "png"] as const) {
      const img = await sharp({ create: { width: 8, height: 4, channels: 3, background: "red" } })
        .toFormat(format)
        .toBuffer();
      expect((await sharp((await transcode(img)).data).metadata()).format).toBe("webp");
    }
  });
  it("destroys on abort and releases slots after errors", async () => {
    const abort = new AbortController();
    const stream = new Readable({ read() {} });
    downloadStream(stream, abort.signal);
    abort.abort();
    expect(stream.destroyed).toBe(true);
    const gate = new UploadAdmissionGate();
    const signal = AbortSignal.timeout(1000);
    await expect(
      gate.run(signal, async () => {
        throw new Error("fixture");
      }),
    ).rejects.toThrow();
    expect(await gate.run(signal, async () => true)).toBe(true);
  });
  it("fails closed without displacing a live key then recovers", () => {
    let now = 0;
    const limits = Object.values(createLimiters(() => now));
    expect(limits.map((l) => [l.maxRequests, l.windowMs])).toEqual([
      [60, 300000],
      [12, 300000],
      [5, 600000],
      [8, 600000],
      [20, 300000],
      [30, 300000],
    ]);
    for (const l of limits) {
      const buckets: ReadonlyMap<string, unknown> = Reflect.get(l, "buckets");
      for (let i = 0; i < l.maxRequests; i++) l.consume("first");
      for (let i = 1; i < 4096; i++) l.consume("input".repeat(100) + i);
      expect(buckets.size).toBe(4096);
      expect([...buckets.keys()].every((k) => /^[0-9a-f]{64}$/.test(k))).toBe(true);
      expect(() => l.consume("overflow")).toThrowError(
        expect.objectContaining({ status: 429, details: { retryAfterSeconds: 60 } }),
      );
      expect(() => l.consume("first")).toThrow();
      now += l.windowMs - 1;
      expect(() => l.consume("first")).toThrowError(
        expect.objectContaining({ details: { retryAfterSeconds: 1 } }),
      );
      now++;
      l.consume("overflow");
      l.consume("first");
      expect(buckets.size).toBe(2);
    }
  });
  it("bounds UTF-16 and UTF-8 before contextual scoring", () => {
    expect([7, 8, 128, 129].map((n) => checkPasswordBounds("x".repeat(n)))).toEqual([
      false,
      true,
      true,
      false,
    ]);
    expect(checkPasswordBounds("测试管理员测试管理员测试管理员", { maxUtf8Bytes: 22 })).toBe(false);
    expect(strongPassword("测试管理员测试管理员测试管理员", "admin", "测试管理员")).toBe(false);
    expect(strongPassword("orchidcoralvioletwilderness", "admin", "测试管理员")).toBe(true);
    expect(
      LoginRequestSchema.safeParse({ username: "u".repeat(128), password: "x".repeat(1024) })
        .success,
    ).toBe(true);
    expect(LoginRequestSchema.safeParse({ username: "u".repeat(129), password: "p" }).success).toBe(
      false,
    );
    expect(
      UpdateProfileRequestSchema.safeParse({ currentPassword: "x".repeat(1025) }).success,
    ).toBe(false);
  });
  it("checks production boundaries without exposing inputs", () => {
    const base = loadConfig({
      isProduction: true,
      bootstrapAdminUsername: "admin",
      bootstrapAdminDisplayName: "测试管理员",
      appOrigin: "https://suite.invalid",
      databaseUrl: "postgres://member:unique@localhost:5432/test",
      authSecret: "A".repeat(32),
      internalProxySecret: "B".repeat(32),
    });
    assertValidConfig(base, {});
    for (const patch of [
      { authChannelPolicy: "dual" as const },
      { databaseUrl: "pglite://memory" },
      { apiHost: "0.0.0.0" },
      { passkeyOrigins: new Set(["https://foreign.invalid"]) },
      { trustedOrigins: new Set(["https://site.invalid/"]) },
      { bootstrapAdminPassword: "测试管理员测试管理员测试管理员" },
      { bootstrapAdminUsername: " " },
      { authChannelPolicy: "bearer_only" as const },
      { isProduction: false, bootstrapAdminUsername: "", bootstrapAdminPassword: "valid" },
      { internalProxySecret: base.authSecret },
      ...[0, 1.5, 26].map((maxUploadSizeMb) => ({ maxUploadSizeMb })),
    ]) {
      expect(() => assertValidConfig({ ...base, ...patch }, {})).toThrow();
    }
  });
});
