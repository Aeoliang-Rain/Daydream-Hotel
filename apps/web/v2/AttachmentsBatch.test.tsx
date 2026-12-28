// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { attachments } from "../../../platform/sdk/src/files";
import { Attachments } from "./Attachments";

vi.mock("./connection", () => ({ rpc: async () => [] }));
afterEach(cleanup);

function setup() {
  const files = attachments({ request: async <T,>() => [] as T });
  const upload = vi.spyOn(files, "upload");
  const list = vi.spyOn(files, "list");
  render(<Attachments dreamId="book" files={files} />);
  function select(name: string) {
    const file = new File(["text"], name, { type: "text/plain" });
    fireEvent.change(screen.getByLabelText("选择本地文件"), { target: { files: [file] } });
  }
  return { select, upload, list };
}

const click = (name: string) => fireEvent.click(screen.getByRole("button", { name }));

it("clears the previous upload notice on a new selection, cancellation or failure", async () => {
  const { select, upload, list } = setup();
  upload.mockResolvedValueOnce("first").mockRejectedValueOnce(Error("UNAVAILABLE"));
  select("first.txt");
  click("同意并上传");
  await screen.findByText(/已存入此梦境。文件名为 first.txt/);

  select("second.txt");
  expect(screen.queryByText(/已存入/)).toBeNull();
  click("取消");
  expect(screen.queryByText(/已存入/)).toBeNull();
  expect(upload).toHaveBeenCalledTimes(1);

  select("second.txt");
  click("同意并上传");
  await screen.findByRole("button", { name: "手动重试" });
  expect(screen.queryByText(/已存入/)).toBeNull();
  expect(upload).toHaveBeenCalledTimes(2);
  expect(list).toHaveBeenCalledTimes(2);

  upload.mockResolvedValueOnce("second");
  click("手动重试");
  await screen.findByText(/已存入此梦境。文件名为 second.txt/);
});

it("refreshes the file list without announcing an older upload for the pending batch", async () => {
  const { select, upload, list } = setup();
  let finish!: (id: string) => void;
  upload.mockReturnValueOnce(
    new Promise((resolve) => {
      finish = resolve;
    }),
  );
  select("first.txt");
  click("同意并上传");
  await waitFor(() => expect(upload).toHaveBeenCalledOnce());
  select("second.txt");
  finish("first");
  await waitFor(() => expect(list).toHaveBeenCalledTimes(2));
  expect(screen.getByText("second.txt")).toBeTruthy();
  expect(screen.queryByText(/已存入/)).toBeNull();
  click("取消");
  expect(upload).toHaveBeenCalledOnce();
});
