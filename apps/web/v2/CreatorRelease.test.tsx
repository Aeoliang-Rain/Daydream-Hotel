import { renderToStaticMarkup } from "react-dom/server";
import { expect, test, vi } from "vitest";
import { developer } from "../../../platform/sdk/src/developer";
import type { Program, Resource } from "../../../platform/sdk/src/program";
import { ManifestReview, correctionReview } from "./CreatorRelease";
vi.mock("./connection", () => ({ rpc: vi.fn() }));
test.each(["database", "folder"] as const)(
  "release review rejects generic %s disclosures before showing a field audit",
  (kind) => {
    const resource: Resource = {
      id: "diary",
      kind,
      label: "日记库",
      classification: "private",
      encrypted: false,
      location: "cloud",
      access: "owner",
    };
    const manifest = {
      format: "daydream.dream/1",
      layers: {},
      requirements: { required: [], optional: [] },
      actions: [],
      resources: [resource],
    } as unknown as Program;
    const render = () => renderToStaticMarkup(<ManifestReview manifest={manifest} />);
    for (const content of [undefined, "", "个人信息", "示例邮箱 test@example.invalid"]) {
      resource.privacy =
        content === undefined
          ? undefined
          : { revision: 1, purpose: "旅程回顾", contents: [content] };
      const raw = render();
      expect(raw).toContain('role="alert"');
      expect(raw).not.toContain("test@example.invalid");
    }
    if (kind === "database")
      resource.schema = { version: 1, tables: { diary: { columns: { body: { type: "text" } } } } };
    resource.privacy = { revision: 2, purpose: "旅程回顾", contents: ["日记正文", "写作日期"] };
    const raw = render();
    expect(raw).not.toContain('role="alert"');
    expect(raw).toContain("日记正文、写作日期");
    expect(raw).toContain("隐私声明修订 2");
    if (kind === "database") {
      expect(raw).toContain("表 diary · body");
      expect(raw).toContain("严格结构 · 本人读写");
    }
  },
);
test("review is bound to two packages, rejects expansion and never infers a receipt", async () => {
  const release = (digest: string, contents: string[], revision = 1) => ({
    revision: "source",
    digest,
    manifest: {
      format: "daydream.dream/1",
      resources: [
        {
          label: "个人手记",
          kind: "database",
          id: "journal",
          location: "local",
          classification: "private",
          privacy: { purpose: "整理旅行经历", revision, contents },
        },
      ],
    } as unknown as Program,
  });
  const prev = release("first", ["填写日其"]);
  const next = release("second", ["填写日期"]);
  const [notice] = correctionReview(next, prev);
  if (!notice) throw Error("Missing review");
  expect(notice.eligible).toBe(true);
  expect(notice.receipt).toEqual({ resource: "journal", fromDigest: "first", toDigest: "second" });
  expect(correctionReview(next, next)).toEqual([]);
  expect(correctionReview(release("third", ["填写日期", "旅行地点"]), prev)[0]?.eligible).toBe(
    false,
  );
  expect(correctionReview(release("third", ["填写日期", "旅行地点"], 2), prev)).toEqual([]);
  const call = vi.fn();
  const dev = developer(call);
  await dev.publish("test", "second", "first", "compatible");
  expect(call.mock.calls[0]?.[1]).not.toHaveProperty("privacyCorrections");
  await dev.publish("test", "second", "first", "compatible", undefined, [notice.receipt]);
  expect(call.mock.calls[1]?.[1].privacyCorrections).toEqual([notice.receipt]);
});

test("ordinary tables show the resolved mode, permission and scoped cloud writes", () => {
  const manifest = {
    format: "daydream.dream/1",
    layers: {},
    requirements: { required: [], optional: [] },
    actions: [
      {
        name: "news.post",
        version: 1,
        layer: "issuer",
        input: {},
        output: {},
        audience: ["ui"],
        cloud: {
          operation: "record",
          resource: "news",
          table: "stories",
          verb: "create",
          elevate: ["create"],
        },
      },
    ],
    resources: [
      {
        id: "news",
        kind: "database",
        location: "cloud",
        label: "公告",
        classification: "ordinary",
        encrypted: false,
        access: "owner",
        schema: {
          version: 1,
          tables: {
            stories: { permission: "readOnly", columns: { title: { type: "text" } } },
            notes: { mode: "free" },
            drafts: { mode: "free", permission: "members" },
            staff: { mode: "free", permission: "admin" },
          },
        },
      },
    ],
  } as unknown as Program;
  const html = renderToStaticMarkup(
    <ManifestReview
      manifest={manifest}
      recordTables={{ news: { stories: { mode: "strict", permission: "readOnly" } } }}
    />,
  );
  expect(html).toContain("严格结构 · 全员只读");
  expect(html).toContain("自由结构 · 本人读写");
  expect(html).toContain("全员读本人改");
  expect(html).toContain("仅管理端");
  expect(html).toContain("申请额外权限 新增");
});
