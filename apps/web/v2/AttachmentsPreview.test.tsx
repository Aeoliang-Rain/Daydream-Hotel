// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { attachments } from "../../../platform/sdk/src/files";
import { Attachments } from "./Attachments";

vi.mock("./connection", () => ({ rpc: async () => [] }));
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
it("keeps one focused toggle ahead of the loaded image and revokes previous previews", async () => {
  const revoke = vi.fn();
  vi.stubGlobal(
    "URL",
    class extends URL {
      static override createObjectURL = vi
        .fn()
        .mockReturnValueOnce("blob:thumb")
        .mockReturnValueOnce("blob:full")
        .mockReturnValueOnce("blob:new");
      static override revokeObjectURL = revoke;
    },
  );
  const files = attachments({
    request: async <T,>() => [{ id: "p", name: "photo.png", kind: "image/png", bytes: 100 }] as T,
  });
  vi.spyOn(files, "image").mockResolvedValue(new Blob(["preview"], { type: "image/png" }));
  const app = render(<Attachments dreamId="book" files={files} />);
  await screen.findByAltText("基础缩略图");
  const button = screen.getByRole("button", { name: "查看大图" });
  const target = document.getElementById(button.getAttribute("aria-controls")!);
  button.focus();
  fireEvent.click(button);
  const image = await screen.findByAltText("高清预览");
  expect(target?.contains(image)).toBe(true);
  expect(button.nextElementSibling).toBe(target);
  expect(button.getAttribute("aria-expanded")).toBe("true");
  fireEvent.load(image);
  expect(document.activeElement).toBe(button);
  fireEvent.click(button);
  await screen.findByAltText("基础缩略图");
  expect(document.activeElement).toBe(button);
  expect(button.getAttribute("aria-expanded")).toBe("false");
  expect(files.image).toHaveBeenCalledWith("p", "preview");
  app.unmount();
  await waitFor(() =>
    expect(revoke.mock.calls).toEqual([["blob:thumb"], ["blob:full"], ["blob:new"]]),
  );
});
