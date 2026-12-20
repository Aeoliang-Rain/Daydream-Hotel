import { randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { Program } from "../../../platform/sdk/src/program";
import { type Task, hit, localDisplay, sameGrant, validate, viewState } from "./AssistProtocol";
const task: Task = {
  id: randomUUID(),
  account: randomUUID(),
  dream: randomUUID(),
  grant: randomUUID(),
  caller: "QA",
  digest: "a".repeat(64),
  epoch: 8,
  expires: Math.floor(Date.now() / 1000) + 3600,
  kind: "read",
  input: {},
};
describe("public surface automation", () => {
  it("keeps task authority bound to the caller, account, package and data generation", () => {
    validate(task, task.account);
    for (const patch of [
      { caller: "other" },
      { grant: randomUUID() },
      { account: randomUUID() },
      { dream: randomUUID() },
      { digest: "b".repeat(64) },
      { epoch: 9 },
    ]) {
      expect(sameGrant(task, { ...task, ...patch })).toBe(false);
    }
    expect(() => validate(task, randomUUID())).toThrow();
    expect(() => validate({ ...task, expires: 1 }, task.account)).toThrow();
  });
  it("only accepts an empty root launch and rejects extra data", () => {
    const open = (input: Task["input"]) => validate({ ...task, kind: "open", input }, task.account);
    open({});
    open({ path: "/", params: {} });
    for (const input of [
      { path: "/send" },
      { action: "send" },
      { params: { send: true } },
      { params: "" },
      { path: "https://example.test/" },
    ])
      expect(() => open(input)).toThrow();
  });
  it("never routes an automated transition through the caller bridge", () => {
    expect(viewState({ state: { page: 1 } })).toEqual({ page: 1 });
    for (const r of [
      { state: { page: 2 }, call: { name: "send" } },
      { call: null },
      { invoke: "write" },
      [],
      null,
      1,
    ])
      expect(() => viewState(r)).toThrow();
  });
  it("limits public operation to an unprivileged frontend", () => {
    const main = { kind: "js", role: "frontend", requires: {} };
    const p = {
      defaultFrontend: "main",
      layers: { main },
      resources: [],
      actions: [],
      requirements: { required: [], optional: [] },
    };
    const allowed = (q: unknown) => localDisplay(q as Program);
    expect(allowed(p)).toBe(true);
    for (const patch of [
      { resources: [{}] },
      { layers: { main: { ...main, imports: ["music.status"] } } },
      { connections: [{}] },
      { notifications: [{}] },
      { dataMigrations: [{}] },
      { actions: [{}] },
      { layers: { main, extra: main } },
      { layers: { main: { ...main, secure: ["read"] } } },
      { layers: { main: { ...main, allow: ["write"] } } },
      { requirements: { ...p.requirements, required: ["content.read"] } },
      { requirements: { ...p.requirements, localState: "notes" } },
    ])
      expect(allowed({ ...p, ...patch })).toBe(false);
  });
  it("refuses ambiguous and out-of-surface point targets", () => {
    const box = { x: 12, y: 33, w: 90, h: 52, id: "read" };
    expect(hit([box], 12, 33)).toBe("read");
    expect(() => hit([box, box], 12, 33)).toThrow();
    expect(() => hit([box], 11, 33)).toThrow();
    expect(() => hit([box], 102, 33)).toThrow();
    expect(() =>
      validate(
        { ...task, kind: "point", input: { view: randomUUID(), x: 10.5, y: 0 } },
        task.account,
      ),
    ).toThrow();
  });
  it("requires a one-view handle, strict action and fixed draft target", () => {
    const control = (input: Task["input"]) =>
      validate({ ...task, kind: "control", input }, task.account);
    const valid = { view: randomUUID(), id: "_draft", action: "fill", text: "一个草稿" };
    control(valid);
    for (const patch of [
      { view: "x" },
      { id: "host" },
      { action: "submit" },
      { text: "confirm\n" },
      { text: "a".repeat(4097) },
      { send: true },
    ])
      expect(() => control({ ...valid, ...patch })).toThrow();
  });
});
