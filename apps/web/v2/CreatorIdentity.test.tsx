import { renderToStaticMarkup } from "react-dom/server";
import { expect, test, vi } from "vitest";
import { type OriginReceipt, developer } from "../../../platform/sdk/src/developer";
import { CreatorIdentity, ReceiptField, parseReceipt } from "./CreatorIdentity";

const receipt: OriginReceipt = {
  instanceId: "8bf618d7-150c-478a-951d-5d965cc9625f",
  immutableUpstreamAppId: "17ce65d2-9c43-4dc2-b3da-cd784beeff37",
  source: "https://github.com/example/journey",
  revision: "a".repeat(40),
  packageManifestDigest: "c".repeat(64),
  signature: "d".repeat(86),
  format: "daydream.dream/1",
};

test("import form accepts only the signed source shape", () => {
  expect(parseReceipt(JSON.stringify(receipt))).toEqual(receipt);
  for (const value of [
    { ...receipt, token: "no" },
    { ...receipt, format: "unknown" },
    { ...receipt, revision: "HEAD" },
    { ...receipt, packageManifestDigest: "1.0.0" },
    [],
    null,
  ]) {
    expect(parseReceipt(JSON.stringify(value))).toBeUndefined();
  }
  for (const origin of [
    { instanceId: "other" },
    { immutableUpstreamAppId: "other" },
    { source: "other" },
  ]) {
    const field = renderToStaticMarkup(
      <ReceiptField
        text={JSON.stringify({ ...receipt, ...origin })}
        change={vi.fn()}
        busy={false}
        current={receipt}
      />,
    );
    expect(field).toContain("来源与当前梦境不符");
  }
});

test("studio displays both identifiers independently without exporting or publishing on render", () => {
  const rpc = vi.fn();
  const project = {
    id: "local-app-id",
    slug: "local",
    title: "旅途手记",
    current_digest: "b".repeat(64),
    source: receipt.source,
    origin: receipt,
  };
  const show = (source: string) =>
    renderToStaticMarkup(
      <CreatorIdentity
        project={{ ...project, source }}
        tools={developer(rpc)}
        run={vi.fn()}
        refresh={vi.fn()}
      />,
    );
  const html = show(project.source);
  expect(html).toContain(project.id);
  expect(html).toContain(receipt.instanceId);
  expect(html).toContain(receipt.immutableUpstreamAppId);
  expect(html).toContain(receipt.packageManifestDigest);
  expect(html).toContain("导出当前版本来源凭据");
  expect(show("forgejo:internal/private")).not.toContain("导出当前版本来源凭据");
  expect(rpc).not.toHaveBeenCalled();
});
