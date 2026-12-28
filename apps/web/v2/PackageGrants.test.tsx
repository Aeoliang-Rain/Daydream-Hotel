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
