import { describe, expect, it } from "vitest";
import manual from "../../../platform/examples/manual/dream.json?raw";
import manualLock from "../../../platform/examples/manual/dream.lock.json?raw";
import reminder from "../../../platform/examples/reminder/dream.json?raw";
import type { Program } from "../../../platform/sdk/src/program";
import { validateSource } from "./StudioValidation";

describe("local Studio previews", () => {
  it("uses the SDK's executable package digest and the complete lock", async () => {
    const source = await validateSource(manual, manualLock);
    expect(source.digest).toBe(JSON.parse(manualLock).packageManifestDigest);
    const lock = JSON.parse(manualLock);
    lock.layers.main = "a".repeat(64);
    await expect(validateSource(manual, JSON.stringify(lock))).rejects.toThrow(
      "PACKAGE_DIGEST_MISMATCH",
    );
  });
  it("keeps SDK semver independent from the protocol and refuses an unknown format", async () => {
    const pkg = JSON.parse(manual) as Program;
    pkg.sdkVersion = "1.0.0";
    expect((await validateSource(JSON.stringify(pkg))).program.protocolVersion).toBe(5);
    await expect(validateSource(JSON.stringify({ ...pkg, protocolVersion: 1 }))).rejects.toThrow(
      "PROTOCOL",
    );
    await expect(validateSource(JSON.stringify({ ...pkg, manifestVersion: 2 }))).rejects.toThrow(
      "PROTOCOL",
    );
  });
  it("checks the layer before exposing a view and rejects incompatible dependencies", async () => {
    const pkg = JSON.parse(manual) as Program;
    const main = pkg.layers.main!;
    main.sha256 = "f".repeat(64);
    await expect(validateSource(JSON.stringify(pkg))).rejects.toThrow("LAYER_DIGEST_MISMATCH");
    main.requires = { main: 1 };
    await expect(validateSource(JSON.stringify(pkg))).rejects.toThrow("DEPENDENCIES");
  });
  it.each(["数据库", "用户数据", "   ", "测试数据", "password@example.test", "Bearer secret"])(
    "rejects a generic or sensitive private declaration (%#)",
    async (value) => {
      const pkg = JSON.parse(manual) as Program;
      pkg.resources = [
        {
          id: "db",
          kind: "database",
          location: "local",
          access: "owner",
          label: "数据库",
          encrypted: false,
          classification: "private",
          privacy: { purpose: "保存日程安排", contents: [value], revision: 1 },
        },
      ];
      await expect(validateSource(JSON.stringify(pkg))).rejects.toThrow(
        "PRIVACY_DESCRIPTION_REQUIRED",
      );
    },
  );
  it("accepts specific descriptions but rejects an empty declaration", async () => {
    const pkg = JSON.parse(reminder) as Program;
    pkg.resources = [
      {
        id: "notes",
        kind: "folder",
        location: "local",
        access: "owner",
        label: "日程",
        encrypted: false,
        classification: "private",
        privacy: { purpose: "保存日程安排", contents: ["会议标题和与会者昵称"], revision: 1 },
      },
    ];
    await validateSource(JSON.stringify(pkg));
    pkg.resources[0]!.privacy = undefined;
    await expect(validateSource(JSON.stringify(pkg))).rejects.toThrow(
      "PRIVACY_DESCRIPTION_REQUIRED",
    );
  });
});
