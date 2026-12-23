import { describe, expect, it } from "vitest";
import compass from "../../../platform/examples/compass/dream.json?raw";
import manual from "../../../platform/examples/manual/dream.json?raw";
import manualLock from "../../../platform/examples/manual/dream.lock.json?raw";
import notes from "../../../platform/examples/notes/dream.json?raw";
import points from "../../../platform/examples/points/dream.json?raw";
import pulse from "../../../platform/examples/pulse/dream.json?raw";
import radio from "../../../platform/examples/radio/dream.json?raw";
import reminder from "../../../platform/examples/reminder/dream.json?raw";
import report from "../../../platform/examples/report/dream.json?raw";
import tandem from "../../../platform/examples/tandem/dream.json?raw";
import { type Program, bytes } from "../../../platform/sdk/src/program";
import { hash, validateSource } from "./StudioValidation";
import { boundWasm } from "./StudioWasmCheck";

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

  it("accepts all bundled MVP Rust WASM layers in boundWasm and rejects WasmGC types, opcodes, and Tag sections (SEC-29)", async () => {
    for (const raw of [compass, notes, points, pulse, radio, report, tandem]) {
      const pkg = JSON.parse(raw) as Program;
      for (const layer of Object.values(pkg.layers)) {
        if (layer.kind !== "wasm") continue;
        const bin = bytes(layer);
        const bounded = boundWasm(bin, 256);
        expect(WebAssembly.validate(bounded)).toBe(true);
      }
    }

    // Minimal WASM module declaring a WasmGC array type (0x5e) in Type section (1).
    const gcArrayWasm = Uint8Array.of(
      0x00,
      0x61,
      0x73,
      0x6d,
      0x01,
      0x00,
      0x00,
      0x00,
      0x01,
      0x04,
      0x01,
      0x5e,
      0x7f,
      0x01,
    );
    expect(() => boundWasm(gcArrayWasm, 256)).toThrow("INVALID_WASM");

    // Minimal WASM module declaring a WasmGC struct type (0x5f) in Type section (1).
    const gcStructWasm = Uint8Array.of(
      0x00,
      0x61,
      0x73,
      0x6d,
      0x01,
      0x00,
      0x00,
      0x00,
      0x01,
      0x05,
      0x01,
      0x5f,
      0x01,
      0x7f,
      0x01,
    );
    expect(() => boundWasm(gcStructWasm, 256)).toThrow("INVALID_WASM");

    // Minimal WASM module containing a 0xfb WasmGC opcode in Code section (10).
    const gcOpcodeWasm = Uint8Array.of(
      0x00,
      0x61,
      0x73,
      0x6d,
      0x01,
      0x00,
      0x00,
      0x00,
      0x01,
      0x04,
      0x01,
      0x60,
      0x00,
      0x00,
      0x03,
      0x02,
      0x01,
      0x00,
      0x0a,
      0x06,
      0x01,
      0x04,
      0x00,
      0xfb,
      0x00,
      0x0b,
    );
    expect(() => boundWasm(gcOpcodeWasm, 256)).toThrow("INVALID_WASM");

    // Minimal WASM module containing Tag section (13).
    const tagSectionWasm = Uint8Array.of(
      0x00,
      0x61,
      0x73,
      0x6d,
      0x01,
      0x00,
      0x00,
      0x00,
      0x01,
      0x04,
      0x01,
      0x60,
      0x00,
      0x00,
      0x0d,
      0x03,
      0x01,
      0x00,
      0x00,
    );
    expect(() => boundWasm(tagSectionWasm, 256)).toThrow("INVALID_WASM");

    // End-to-end validateSource must reject WasmGC layer before invoking StudioWorker / WebAssembly.compile.
    const pkg = JSON.parse(notes) as Program;
    const wasmLayer = pkg.layers.notebook!;
    wasmLayer.body = Buffer.from(gcArrayWasm).toString("base64url");
    wasmLayer.sha256 = await hash(gcArrayWasm);
    await expect(validateSource(JSON.stringify(pkg))).rejects.toThrow("INVALID_WASM");
  });
});
