// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { createRef, useState } from "react";
import { afterEach, expect, it, vi } from "vitest";
import type { ViewModel } from "../../../platform/sdk/src/program";
import { ProgramSurface } from "./ProgramSurface";

afterEach(cleanup);
const model: ViewModel = {
  title: "窗边便笺",
  size: "large",
  text: "第一行\n第二行",
  input: { label: "写一条便笺", revision: 1, limit: 50 },
  actions: [{ id: "save", label: "保存" }],
};

it("renders the same view and typography while keeping preview outside live assistance", () => {
  const input = createRef<HTMLInputElement>();
  const action = vi.fn();
  const touched = vi.fn();
  const draft = vi.fn();
  const props = {
    input,
    selected: "main",
    disabled: false,
    readOnly: false,
    screen: model,
    onAction: action,
  };
  const ui = render(<ProgramSurface mode="preview" {...props} />);
  const preview = ui.container.querySelector("section")!;
  expect(preview.classList.contains("largeDisplay")).toBe(true);
  expect(preview.hasAttribute("data-public-display")).toBe(false);
  expect(screen.getByRole("heading").textContent).toBe(model.title);
  expect(preview.querySelector("p")?.textContent).toBe(model.text);
  const old = preview.textContent;
  ui.rerender(
    <ProgramSurface {...props} mode="runtime" onPrivateInput={touched} onDraftChange={draft} />,
  );
  const runtime = ui.container.querySelector("section[data-public-display]")!;
  expect(runtime.textContent).toBe(old);
  expect(runtime.classList.contains("largeDisplay")).toBe(true);
  fireEvent.input(input.current!, { target: { value: "sample" } });
  expect(touched).toHaveBeenCalledTimes(1);
  expect(draft).toHaveBeenCalledWith(true);
  expect(touched.mock.invocationCallOrder[0]).toBeLessThan(draft.mock.invocationCallOrder[0]!);
  expect(fireEvent.paste(input.current!)).toBe(false);
  expect(fireEvent.drop(input.current!)).toBe(false);
  fireEvent.click(screen.getByRole("button"));
  expect(action).toHaveBeenCalledWith("save", false);
  ui.rerender(
    <ProgramSurface
      {...props}
      mode="runtime"
      onPrivateInput={touched}
      onDraftChange={draft}
      readOnly
    />,
  );
  expect(input.current?.value).toBe("sample");
  expect(input.current?.readOnly).toBe(true);
  fireEvent.click(screen.getByRole("button"));
  expect(action).toHaveBeenCalledTimes(1);
  ui.rerender(<ProgramSurface {...props} mode="preview" disabled selected="other" />);
  expect(input.current?.value).toBe("");
  expect(input.current?.disabled).toBe(true);
  expect(screen.queryByRole("button")).toBeNull();
});

it("keeps the first character when enabling the draft guard on a private field", () => {
  const input = createRef<HTMLInputElement>();
  const touch = vi.fn();
  function Live() {
    const [dirty, change] = useState(false);
    return (
      <>
        <output>{dirty ? "dirty" : "clean"}</output>
        <ProgramSurface
          mode="runtime"
          input={input}
          screen={model}
          selected="main"
          disabled={false}
          readOnly={false}
          onAction={vi.fn()}
          onPrivateInput={touch}
          onDraftChange={change}
        />
      </>
    );
  }
  render(<Live />);
  for (const value of ["d", "da", "", "旅", "旅者"]) {
    fireEvent.input(input.current!, { target: { value } });
    expect(input.current?.value).toBe(value);
    expect(screen.getByRole("status").textContent).toBe(value ? "dirty" : "clean");
  }
  expect(touch).toHaveBeenCalledTimes(5);
});
