// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { StudioTools } from "./StudioTools";

const { rpc, post } = vi.hoisted(() => ({ rpc: vi.fn(), post: vi.fn() }));
vi.mock("./connection", () => ({ rpc, post, windowsClient: true }));

const tool = { id: "ee26ea43-b152-4fa8-b64c-7d2664dc2399", caller: "Local IDE", expiresIn: 150 };
const target = {
  dream: "710aee3b-ac6a-44a0-bc5d-9a75148e93af",
  digest: "a".repeat(64),
  revision: "f".repeat(40),
  base: null,
};
const report = {
  ...target,
  inputSha256: "b".repeat(64),
  host: { tools: true, compileLocal: false },
  instance: { allowWasm: true, allowRust: false, rustOnline: false },
  quota: { remaining: 4, limit: 10 },
  authorization: { publish: true },
  candidate: { signed: true, eligible: true, sourcePolicy: true },
};

beforeEach(() => {
  post.mockReset().mockResolvedValue({ tools: [tool] });
  rpc.mockReset().mockResolvedValue(report);
});
afterEach(cleanup);
async function inspect(publishable: boolean) {
  render(<StudioTools {...target} publishable={publishable} />);
  fireEvent.click(screen.getByText("候选能力与开发工具"));
  fireEvent.click(screen.getByText("查询能力和本机配对请求"));
  expect(await screen.findByText(tool.id)).toBeTruthy();
  expect(rpc).toHaveBeenCalledWith("studioCapabilities", {
    dream: target.dream,
    digest: target.digest,
  });
  expect(post).toHaveBeenCalledWith("studio-build", { op: "list" });
  expect(screen.getByText(/4\/10/)).toBeTruthy();
}
it.each([false, true])(
  "keeps read and publication approvals separate (publish=%s)",
  async (publish) => {
    await inspect(publish);
    const release = screen.getByText("允许查询和一次兼容上架请求") as HTMLButtonElement;
    expect(release.disabled).toBe(!publish);
    fireEvent.click(publish ? release : screen.getByText("仅允许查询此候选"));
    await waitFor(() =>
      expect(post).toHaveBeenCalledWith("studio-build", {
        op: "allowCandidate",
        id: tool.id,
        dream: target.dream,
        digest: target.digest,
        base: null,
        publish,
      }),
    );
    expect(rpc.mock.calls.every(([command]) => command === "studioCapabilities")).toBe(true);
  },
);
it("rechecks the current package before allowing a request", async () => {
  await inspect(true);
  rpc.mockResolvedValue({ ...report, base: "f".repeat(64) });
  fireEvent.click(screen.getByText("允许查询和一次兼容上架请求"));
  expect(await screen.findByText(/无法确认该候选/)).toBeTruthy();
  expect(post).toHaveBeenCalledTimes(1);
});
