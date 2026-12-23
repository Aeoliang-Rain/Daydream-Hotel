import { describe, expect, it } from "vitest";
import { publishedContent } from "../../../platform/sdk/src/content";
import type { Transport } from "../../../platform/sdk/src/host";
import type { Program } from "../../../platform/sdk/src/program";
import { fingerprint } from "./MigrationFiles";
import { readPublished } from "./MigrationReader";

const context = {
  dream: "fixture",
  version: "0.1.0",
  digest: "a".repeat(64),
  hostSdkVersion: "0.5.1",
  epoch: 2,
  owner: "never-forwarded",
};
const program = {
  version: "0.1.0",
  manifestVersion: 1,
  protocolVersion: 5,
  layers: { ui: { role: "frontend" } },
  actions: [],
  requirements: { required: ["content.read"] },
} as unknown as Program;
const first = publishedContent.list();
const record = { id: "book", data: { title: "Seaside" }, files: ["cover"] };
const page = { schema: 1, revision: 2, next: null, records: [record] };
function response(result: unknown, epoch = 2): Transport {
  return async <T>() => ({ state: "UPDATE_AVAILABLE", epoch, result }) as T;
}
describe("signed public content channel", () => {
  it("binds only verified metadata and only declared public fields", async () => {
    const run: Transport = async <T>(command: string, data?: unknown) => {
      expect(command).toBe("studioContent");
      expect(data).toEqual({
        dream: context.dream,
        version: context.version,
        digest: context.digest,
        hostSdkVersion: "0.5.1",
        epoch: 2,
        sdk: 5,
        manifestVersion: 1,
        protocolVersion: 5,
        type: "list",
        offset: 0,
      });
      return { state: "UPDATE_AVAILABLE", epoch: 2, result: page } as T;
    };
    expect(await readPublished(run, context, program, "ui", first)).toEqual({
      available: true,
      value: page,
    });
    await expect(readPublished(response(page, 3), context, program, "ui", first)).rejects.toThrow(
      "DATA_GENERATION_CHANGED",
    );
  });
  it("rejects undeclared calls, guest-chosen scopes, and unbounded requests before RPC", async () => {
    let n = 0;
    const blocked: Transport = async () => {
      n++;
      throw Error("Unexpected request");
    };
    for (const extra of [
      { dream: "other" },
      { member: "x" },
      { type: "read" },
      { epoch: 3 },
      { type: "part", asset: "../asset" },
      { offset: -1 },
      { offset: 1, asset: "cover", type: "part" },
    ]) {
      const call = { ...first, input: { ...first.input, ...extra } };
      await expect(readPublished(blocked, context, program, "ui", call)).rejects.toThrow(
        "OPERATION_DENIED",
      );
    }
    const other = { ...program, requirements: { ...program.requirements, required: [] } };
    await expect(readPublished(blocked, context, other, "ui", first)).rejects.toThrow(
      "OPERATION_DENIED",
    );
    expect(n).toBe(0);
  });
  it("refuses private member values, restricted fields, escaped pagination or oversized replies", async () => {
    const privateRows = [
      { ...record, member: crypto.randomUUID() },
      { ...record, data: { private_key: "restricted" } },
      { ...record, data: { auth_key: "restricted" } },
      { ...record, data: { prop: { nested: 1 } } },
    ];
    for (const unsafe of [
      ...privateRows.map((r) => ({ ...page, records: [r] })),
      { ...page, personal: [] },
      { ...page, next: 0 },
      { ...page, records: Array(51).fill(record) },
    ]) {
      await expect(readPublished(response(unsafe), context, program, "ui", first)).rejects.toThrow(
        "INVALID_CONTENT",
      );
    }
  });
  it("validates file ranges, MIME, chunk hashes and full-file digests for one-block files", async () => {
    const chunk = new TextEncoder().encode("abc");
    const hash = await fingerprint(chunk);
    const file = {
      offset: 0,
      bytes: 3,
      mime: "text/plain",
      name: "note.txt",
      sha256: hash,
      fileSha256: hash,
      next: null,
      content: "YWJj",
    };
    const part = publishedContent.part("cover");
    expect((await readPublished(response(file), context, program, "ui", part)).value).toEqual(file);
    for (const change of [
      { sha256: "e".repeat(64) },
      { name: "../secret" },
      { mime: "text/html" },
      { fileSha256: "f".repeat(64) },
      { offset: 1 },
      { next: 10 },
    ]) {
      await expect(
        readPublished(response({ ...file, ...change }), context, program, "ui", part),
      ).rejects.toThrow("INVALID_CONTENT");
    }
  });
});
