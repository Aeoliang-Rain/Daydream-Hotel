// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { PackageGrants, reviewProgram } from "./PackageGrants";
afterEach(cleanup);
const required = ["localCompute", "mediaPlayback", "localState"];
test("separates required native capabilities and binds a later review to missing scopes", () => {
  const revoke = vi.fn();
  const active = { required, granted: ["open", ...required], online: true, busy: false, revoke };
  const { rerender } = render(<PackageGrants {...active} />);
  fireEvent.click(screen.getByRole("button", { name: "撤回本机计算并关闭梦境" }));
  expect(revoke.mock.calls).toEqual([["localCompute", "本机计算"]]);
  const granted = ["open", "mediaPlayback", "localState"];
  rerender(<PackageGrants {...active} granted={granted} />);
  expect(screen.queryByRole("button", { name: "撤回本机计算并关闭梦境" })).toBeNull();
  expect(screen.getAllByRole("button")).toHaveLength(2);
  expect(reviewProgram(required, granted)).toEqual({ allow: required, review: ["localCompute"] });
  expect(reviewProgram(required, [])).toEqual({ allow: required });
});
test("never pretends the offline copy was revoked before the hotel confirms", () => {
  const revoke = vi.fn();
  const active = { required, granted: ["open", ...required], online: false, busy: false, revoke };
  const { rerender } = render(<PackageGrants {...active} />);
  for (const b of screen.getAllByRole("button")) fireEvent.click(b);
  rerender(<PackageGrants {...active} online busy />);
  for (const b of screen.getAllByRole("button")) fireEvent.click(b);
  expect(revoke).not.toHaveBeenCalled();
});

test("scopes a run to new computation and storage, preserving unchanged modules", () => {
  const granted = [
    "open",
    "mediaPlayback",
    "localCompute:base",
    "reviewModule:capture",
    "reviewModule:bridge",
  ];
  const change = vi.fn();
  const revoke = vi.fn();
  render(
    <PackageGrants
      required={required}
      granted={granted}
      online
      busy={false}
      revoke={revoke}
      temporary={["localState"]}
      onTemporaryChange={change}
    />,
  );
  fireEvent.click(screen.getByRole("checkbox", { name: "待确认模块仅允许本次运行" }));
  expect(change.mock.calls).toEqual([[["localState", "localCompute"]]]);
  expect(screen.getAllByRole("checkbox")).toHaveLength(2);
  expect(screen.getByText("已保留模块 base")).toBeTruthy();
  expect(screen.getByText("待确认模块 bridge、capture")).toBeTruthy();
  expect(reviewProgram(required, granted, [...required, "read"])).toEqual({
    allow: required,
    review: ["localCompute", "localState"],
    temporary: ["localCompute", "localState"],
    reviewModules: ["bridge", "capture"],
  });
  expect(reviewProgram(required, [], [...required, "write"])).toEqual({
    allow: required,
    temporary: ["localCompute", "localState"],
  });
  expect(reviewProgram(required, ["open", "localCompute", "localState"], required)).toEqual({
    allow: required,
    review: ["mediaPlayback"],
  });
  fireEvent.click(screen.getByRole("button", { name: "撤回本机计算并关闭梦境" }));
  expect(revoke.mock.calls).toEqual([["localCompute", "本机计算"]]);
});
