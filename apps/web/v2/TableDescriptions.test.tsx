import { renderToStaticMarkup } from "react-dom/server";
import { expect, test, vi } from "vitest";
import { type Settings, manage } from "../../../platform/sdk/src/policy";
import type { RecordPolicy } from "../../../platform/sdk/src/records";
import { Directory } from "./PolicyScope";
import { StudioTables } from "./RecordPolicyPanel";

vi.mock("./connection", () => ({ rpc: vi.fn() }));

test("new tables default to strict and own regardless of the order of available modes", () => {
  const settings: RecordPolicy = {
    revision: 1,
    modes: ["free", "mixed", "strict"],
    intervalMs: 250,
    perMinute: 10,
    subscriptions: 1,
  };
  const html = renderToStaticMarkup(<StudioTables settings={settings} />);
  expect(html).toContain("&quot;mode&quot;: &quot;strict&quot;");
  expect(html).toContain("&quot;permission&quot;: &quot;own&quot;");
  for (const label of ["本人读写", "全员读本人改", "全员只读", "仅管理端"])
    expect(html).toContain(label);
  const restricted = renderToStaticMarkup(
    <StudioTables settings={{ ...settings, modes: ["free"] }} />,
  );
  expect(restricted).toContain("严格结构未开放，请选择结构");
  expect(restricted).not.toContain("&quot;mode&quot;: &quot;free&quot;");
  const unavailable = renderToStaticMarkup(<StudioTables settings={{ ...settings, modes: [] }} />);
  expect(unavailable).toContain("管理员尚未开放数据表");
  expect(unavailable).not.toContain("&quot;journey&quot;");
});

test("developer-defined role IDs are scoped to the dream directory", () => {
  const props = { api: manage(vi.fn()), data: { revision: 1 } as Settings, execute: vi.fn() };
  const hotel = renderToStaticMarkup(<Directory {...props} />);
  const dream = renderToStaticMarkup(<Directory {...props} dream="bulletin" />);
  expect(hotel).not.toContain("角色编号（可选）");
  expect(dream).toContain("角色编号（可选）");
  expect(dream).toContain('name="roleId"');
});
