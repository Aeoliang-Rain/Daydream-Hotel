import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { NoteCloseGuard, type NoteClosers } from "./NoteCloseGuard";

afterEach(cleanup);
it("guards only changed notes and allows cancel, discard and confirmed save, including failed writes", async () => {
  const closers: NoteClosers = new Map();
  const quit = vi.fn();
  const save = vi.fn().mockResolvedValueOnce(false).mockResolvedValueOnce(true);
  const view = (dirty: boolean, busy = false) => (
    <NoteCloseGuard
      id="one"
      closers={closers}
      dirty={dirty}
      busy={busy}
      readonly={false}
      save={save}
      quit={quit}
    />
  );
  const { rerender, unmount } = render(view(false));
  const unload = () => window.dispatchEvent(new Event("beforeunload", { cancelable: true }));
  expect(closers.size).toBe(0);
  expect(unload()).toBe(true);
  rerender(view(true));
  expect(unload()).toBe(false);
  expect(closers.has("other")).toBe(false);
  const open = () =>
    act(() => {
      closers.get("one")?.();
    });
  open();
  fireEvent.click(screen.getByText("取消"));
  expect(quit).not.toHaveBeenCalled();
  open();
  fireEvent.click(screen.getByText("保存并关闭"));
  await waitFor(() => expect(screen.queryByText("保存并关闭")).toBeNull());
  expect(quit).not.toHaveBeenCalled();
  expect(unload()).toBe(false);
  rerender(view(true, true));
  open();
  expect(screen.queryByText("保存并关闭")).toBeNull();
  rerender(view(true));
  open();
  fireEvent.click(screen.getByText("保存并关闭"));
  await waitFor(() => expect(quit).toHaveBeenCalledOnce());
  expect(save).toHaveBeenCalledTimes(2);
  fireEvent.click(screen.getByText("放弃更改并关闭"));
  expect(quit).toHaveBeenCalledTimes(2);
  expect(save).toHaveBeenCalledTimes(2);
  unmount();
  expect(unload()).toBe(true);
  expect(closers.size).toBe(0);
});
