import { describe, expect, it } from "vitest";
import type { Listing } from "../../../platform/sdk/src/client";
import { type Command, type Selection, authorization, supportedAction } from "./AutomationPolicy";
import { guidance } from "./Prompt";

const target = { id: "manual", digest: "a".repeat(64), version: "0.1.0" } as Listing;
const action: Command = {
  name: "test",
  version: 2,
  input: { caption: "string" },
  output: { changed: "boolean" },
  risk: "low",
  sideEffect: "write",
};
const grant: Selection = {
  target,
  info: { actions: [action], epoch: 2 },
  duration: "once",
  minutes: 10,
  rate: 4,
  views: [],
  args: new Map([["test", '{"caption":"hello"}']]),
};
describe("native automation authorization", () => {
  it("binds the exact edition, epoch, arguments and rate without exposing the pairing secret", () => {
    expect(authorization(grant)).toEqual({
      dream: "manual",
      digest: target.digest,
      version: "0.1.0",
      epoch: 2,
      duration: "once",
      perMinute: 4,
      views: [],
      actions: [{ name: "test", version: 2, input: { caption: "hello" } }],
    });
    expect(() => authorization({ ...grant, duration: "session" })).toThrow("WRITE");
    expect(() => authorization({ ...grant, rate: 0 })).toThrow("RATE");
    expect(() => authorization({ ...grant, duration: "timed", minutes: 1441 })).toThrow("MINUTES");
  });
  it("requires independent read or image authorization before any interaction", () => {
    const views: Selection = {
      ...grant,
      duration: "timed",
      args: new Map(),
      views: ["read", "control", "visual", "point"],
    };
    expect(authorization(views).seconds).toBe(600);
    for (const bad of [
      [],
      ["control"],
      ["point"],
      ["read", "point"],
      ["visual", "control"],
    ] as Selection["views"][])
      expect(() => authorization({ ...views, views: bad })).toThrow();
    expect(() => authorization({ ...views, duration: "once" })).toThrow("ONCE");
  });
  it("refuses secret-shaped fields, unknown commands and parameter drift", () => {
    expect(supportedAction({ ...action, risk: "high" })).toBe(false);
    expect(supportedAction({ ...action, output: { password: "string" } })).toBe(false);
    expect(supportedAction({ ...action, input: { accessToken: "string" } })).toBe(false);
    for (const caption of [false, "dhr1_test", "Bearer fake", "a".repeat(4096)])
      expect(() =>
        authorization({ ...grant, args: new Map([["test", JSON.stringify({ caption })]]) }),
      ).toThrow("ARGS");
    expect(() => authorization({ ...grant, args: new Map([["other", "{}"]]) })).toThrow("ARGS");
  });
});
describe("client pairing guidance", () => {
  it("keeps manual guidance and published tool help separate across the eight builds", () => {
    for (const product of ["traveler", "studio", "admin"] as const) {
      for (const host of ["web", "windows", "android"]) {
        if (host === "android" && product === "studio") continue;
        for (const step of [-1, 0, 1, 2]) {
          const windows = host === "windows";
          const prose = guidance(product, "0.3.2-preview", step, windows, "51413", windows);
          const agent = windows && product === "traveler";
          const compile = windows && product === "studio";
          expect(prose.includes("daydream-agent")).toBe(agent);
          expect(prose.includes("dream_discover")).toBe(agent);
          expect(prose.includes("51413")).toBe(agent);
          expect(prose.includes("studioAgent")).toBe(compile);
          expect(prose.includes("automation.md")).toBe(agent || compile);
          expect(prose.includes("只提供逐步手动指引")).toBe(!agent && !compile);
          expect(prose).toContain("复制本提示词不授予任何权限");
          expect(prose).toContain("完整酒店前端独立登录");
          expect(prose).toContain("在已登录客户端内操作");
          expect(prose).toContain("无需重新登录");
          expect(prose).toContain("配对不自动继承账号权限");
          expect(prose.includes("工具授权确认")).toBe(agent);
          expect(prose).toContain("脚本");
          expect(prose).toContain("更高层级受信界面");
          expect(prose).toContain("不得越权、自授或代点");
          expect(prose).toContain("权限不足时停止操作");
          expect(prose).not.toMatch(
            /dhr1_|https?:|127\.0\.0\.1|192\.168\.|Bearer|Cookie|Token|PRIVATE KEY|api[_-]?key|password/i,
          );
        }
      }
      const marker = "A01_SENTINEL";
      expect(guidance(product, marker, 999, true, marker, true)).not.toContain(marker);
    }
  });
  it("prints only this native traveler port, including a reminder to recheck it", () => {
    const text = guidance("traveler", "0.3.2-preview", 0, true, "51413");
    expect(text).toContain("本机端口为 51413");
    expect(text).toContain("重启后");
    expect(text).toContain("配对编号末八位");
    expect(text).not.toMatch(/dhr1_|https?:|127\.0\.0\.1/i);
    for (const product of ["studio", "admin", "traveler"] as const) {
      expect(guidance(product, "0.3.2-preview", 1, product !== "traveler", "51413")).not.toContain(
        "51413",
      );
    }
    for (const port of ["", "0", "65536", "1234/path", "localhost:51413", "5543\nBearer secret"]) {
      expect(guidance("traveler", "0.3.2", 0, true, port)).not.toContain("本机端口为");
    }
  });
});

it("keeps object consent separate from views and permanent grants", () => {
  const object = {
    resource: "journal",
    object: "6e9b8cd4-9c2d-491b-b126-2e314aa250a3",
    mode: "search" as const,
    query: "冬天",
  };
  const s: Selection = {
    ...grant,
    args: new Map(),
    object,
    info: {
      epoch: 1,
      actions: [],
      resources: [{ id: "journal", label: "日记", classification: "private" }],
    },
  };
  expect(authorization(s).object).toEqual(object);
  const cloud = { ...object, cloud: true as const, object: "first" };
  const remote = {
    ...s,
    object: cloud,
    info: {
      ...s.info,
      resources: [{ location: "cloud", id: "journal", label: "日记", classification: "private" }],
    },
  };
  expect(authorization(remote).object).toEqual(cloud);
  expect(() => authorization({ ...s, object: cloud })).toThrow("OBJECT");
  expect(() => authorization({ ...remote, object })).toThrow("OBJECT");
  expect(() => authorization({ ...remote, object: { ...cloud, object: "@private" } })).toThrow(
    "OBJECT",
  );
  expect(() => authorization({ ...s, duration: "persistent" })).toThrow("SEPARATE_OBJECT");
  expect(() => authorization({ ...s, views: ["read"] })).toThrow("SEPARATE_OBJECT");
  expect(() => authorization({ ...s, object: { ...object, resource: "sleep" } })).toThrow("OBJECT");
  expect(() => authorization({ ...s, object: { ...object, query: "" } })).toThrow("OBJECT");
});
