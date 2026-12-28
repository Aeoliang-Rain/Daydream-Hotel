// @vitest-environment node
// Exercise File.arrayBuffer and Web Crypto with real implementations.
import { describe, expect, it } from "vitest";
import { type DataTask, studioData, studioProjects } from "../../../platform/sdk/src/migration";
import {
  type Prepared,
  download,
  fingerprint,
  newSecret,
  prepareImport,
  upload,
  validSource,
} from "./MigrationFiles";
const mapping = { key: "id", rename: {} };
const read = (bytes: Uint8Array) => JSON.parse(new TextDecoder().decode(bytes));
function textFile(raw: string, name = "data.json") {
  return new File([raw], name, { type: "text/plain" });
}
function task(data: Prepared): DataTask {
  return {
    id: crypto.randomUUID(),
    kind: "import",
    state: "upload",
    batch: crypto.randomUUID(),
    total: data.bytes.length,
    sha256: data.sha256,
    progress: 0,
    created: "",
    expires: "",
  };
}
describe("creator data operations", () => {
  it("always scopes operations including receipts to a single dream", async () => {
    const seen: Array<unknown> = [];
    async function send<T>(command: string, p?: unknown): Promise<T> {
      expect(command).toEqual("studioData");
      seen.push(p);
      return {} as T;
    }
    await studioProjects(send);
    const api = studioData(send, "books");
    await api.status();
    await api.activate("task", "one-time");
    await api.grant(3, "traveler", [], 0);
    expect(seen).toEqual([
      { op: "projects" },
      { op: "status", dream: "books" },
      { op: "activate", dream: "books", task: "task", confirm: "one-time", confirmDream: "books" },
      {
        op: "grant",
        dream: "books",
        authority: 3,
        maintainer: "traveler",
        permissions: [],
        hours: 0,
      },
    ]);
  });
  it("parses quoted records with stable IDs, embedded delimiters and line breaks", async () => {
    const src = textFile('编号,书名,extra\r\nfirst,"sea, ""dawn""\nmoon",\r\n', "a.csv");
    const data = await prepareImport(src, 3, { key: "编号", rename: { 书名: "title" } });
    expect(read(data.bytes)).toMatchObject({
      format: "daydream.source/1",
      schema: 3,
      records: [{ id: "first", data: { title: 'sea, "dawn"\nmoon', extra: "" } }],
    });
    expect(data.sha256).toBe(
      (await prepareImport(src, 3, { key: "编号", rename: { 书名: "title" } })).sha256,
    );
  });
  it("rejects sensitive input even if remapped, ambiguous IDs or columns", async () => {
    for (const raw of ["id,password\na,x", "id,令牌\na,x", "id,role\na,x", "id,api-key\na,x"]) {
      const column = raw.split("\n")[0]?.slice(3) ?? "";
      await expect(
        prepareImport(textFile(raw, "a.csv"), 1, { key: "id", rename: { [column]: "title" } }),
      ).rejects.toThrow("RESTRICTED_FIELD");
    }
    for (const raw of [
      "id,value\na,x\na,y",
      "id,id\na,x",
      'id,value\na,"never_closed',
      "id,title\nx,y,z",
    ]) {
      await expect(prepareImport(textFile(raw, "a.csv"), 1, mapping)).rejects.toThrow();
    }
    for (const source of ["", "https://remote", "foo@bar", "cloud\n", "a".repeat(81)]) {
      expect(validSource(source)).toBe(false);
    }
  });
  it("bounds JSONL before parsing an excess line and honours cancellation", async () => {
    const input = Array.from({ length: 5000 }, (_, i) =>
      JSON.stringify({ id: `row-${i}`, data: { title: "样本" } }),
    ).join("\n");
    const file = textFile(input, "records.jsonl");
    expect((await prepareImport(file, 1, mapping)).records).toBe(5000);
    const excess = textFile(`${input}\n  \nnot-json`, "excess.jsonl");
    await expect(prepareImport(excess, 1, mapping)).rejects.toThrow("DATA_PACKAGE_TOO_LARGE");
    const controller = new AbortController();
    const checking = prepareImport(file, 1, mapping, controller.signal);
    controller.abort();
    await expect(checking).rejects.toMatchObject({ name: "AbortError" });
  });

  it("retains JSONL scalar types and rejects credentials and attachments on member rows", async () => {
    const member = crypto.randomUUID();
    const row = { id: "book", data: { read: false, year: 2025, note: null }, member };
    const input = await prepareImport(textFile(JSON.stringify(row), "a.jsonl"), 2, mapping);
    expect(input.members).toBe(1);
    expect(read(input.bytes).records[0]).toEqual(row);
    for (const extra of [
      { data: { permissions: true } },
      { files: ["absent"] },
      { data: { title: { private: 1 } } },
      { member: "reader@example.com" },
      { session: "test" },
    ]) {
      await expect(
        prepareImport(textFile(JSON.stringify({ ...row, ...extra }), "a.jsonl"), 2, mapping),
      ).rejects.toThrow();
    }
  });
  it("keys member records separately and submits existing hotel references for preview", async () => {
    const records = [
      { id: "book", data: { public: true }, files: ["hotel-cover"] },
      { id: "book", member: crypto.randomUUID(), data: { marked: true } },
    ];
    const src = textFile(records.map((r) => JSON.stringify(r)).join("\n"), "rows.jsonl");
    const pkg = await prepareImport(src, 1, mapping);
    expect(pkg.members).toBe(1);
    expect(pkg.existing).toBe(1);
  });
  it("verifies declared schema and attachment hashes before upload", async () => {
    const bytes = new TextEncoder().encode("abc");
    const file = {
      id: "cover",
      name: "cover.txt",
      kind: "text/plain",
      bytes: 3,
      sha256: await fingerprint(bytes),
      content: "YWJj",
    };
    const pkg = {
      format: "daydream.source/1",
      schema: 1,
      records: [{ id: "book", data: { title: "Moon" }, files: ["cover"] }],
      files: [file],
    };
    expect((await prepareImport(textFile(JSON.stringify(pkg)), 1, mapping)).attachments).toBe(1);
    await expect(prepareImport(textFile(JSON.stringify(pkg)), 2, mapping)).rejects.toThrow();
    file.content = "YWJk";
    await expect(prepareImport(textFile(JSON.stringify(pkg)), 1, mapping)).rejects.toThrow(
      "CORRUPT_ATTACHMENT",
    );
  });
  it("resumes only at the server offset and never continues after abort", async () => {
    const bytes = new Uint8Array(600000);
    const data = { bytes, sha256: await fingerprint(bytes), encrypted: false };
    const t = task(data);
    t.progress = 21;
    const seen: number[] = [];
    const api = {
      ...studioData(async <T>() => ({}) as T, "books"),
      upload: async (id: string, n: number, chunk: string, digest: string) => {
        expect(id).toBe(t.id);
        seen.push(n);
        const len = atob(chunk).length;
        expect(digest).toBe(await fingerprint(bytes.subarray(n, n + len)));
        return { ...t, progress: n + len };
      },
    };
    const signal = new AbortController();
    await expect(upload(api, t, data, signal.signal, () => signal.abort())).rejects.toThrow();
    expect(seen).toEqual([21]);
    await expect(
      upload(api, t, { ...data, sha256: "bad" }, new AbortController().signal, () => {}),
    ).rejects.toThrow("BATCH_CONFLICT");
  });
  it("reads a partial final chunk and reports a structured error for surplus bytes", async () => {
    const size = 256 * 1024;
    const data = new Uint8Array(size + 17);
    data.set(new TextEncoder().encode("DDHDATA1"));
    const pkg = await prepareImport(new File([data], "tail.ddh"), 1, mapping);
    const t = task(pkg);
    t.kind = "export";
    t.state = "ready";
    let surplus = false;
    const api = {
      ...studioData(async <T>() => ({}) as T, "books"),
      download: async (_id: string, offset: number) => {
        const chunk = offset && surplus ? new Uint8Array(18) : data.slice(offset, offset + size);
        return {
          offset,
          total: t.total,
          chunk: Buffer.from(chunk).toString("base64"),
          sha256: await fingerprint(chunk),
        };
      },
    };
    const progress: number[] = [];
    const go = () => download(api, t, new AbortController().signal, (n) => progress.push(n));
    expect(await go()).toEqual(data);
    expect(progress).toEqual([size, data.length]);
    surplus = true;
    progress.length = 0;
    await expect(go()).rejects.toThrow("CORRUPT_DOWNLOAD");
    expect(progress).toEqual([size]);
  });
  it("accepts only ciphertext with valid chunk and complete digest", async () => {
    const bytes = new TextEncoder().encode("DDHDATA1encrypted-fixture");
    const pkg = await prepareImport(new File([bytes], "a.ddh"), 1, mapping);
    expect(pkg.encrypted).toBe(true);
    const t = task(pkg);
    t.kind = "export";
    t.state = "ready";
    const api = {
      ...studioData(async <T>() => ({}) as T, "books"),
      download: async () => ({
        offset: 0,
        chunk: btoa(String.fromCharCode(...bytes)),
        total: t.total,
        sha256: pkg.sha256,
      }),
    };
    const go = () => download(api, t, new AbortController().signal, () => {});
    expect(await go()).toEqual(bytes);
    t.sha256 = "bad";
    await expect(go()).rejects.toThrow("CORRUPT_DOWNLOAD");
    const first = newSecret();
    expect(/^[A-Za-z0-9_-]{43}$/.test(first)).toBe(true);
    expect(first === newSecret()).toBe(false);
  });
});
