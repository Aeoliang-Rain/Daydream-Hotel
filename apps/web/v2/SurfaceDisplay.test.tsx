// @vitest-environment jsdom
import { cleanup, fireEvent, render } from "@testing-library/react";
import { useState } from "react";
import { afterEach, expect, it } from "vitest";
import { Surface } from "./Surface";

afterEach(cleanup);

it("keeps one draft, its caret and visibility through a move to another document and back", () => {
  let mounts = 0;
  function Draft() {
    const [text, write] = useState(() => {
      mounts++;
      return "";
    });
    return <textarea value={text} onChange={(e) => write(e.target.value)} />;
  }
  const frame = document.createElement("iframe");
  document.body.append(frame);
  try {
    const other = frame.contentDocument!;
    const view = (target: HTMLElement | null, mode: string) => (
      <Surface to={target} mode={mode} visible insets={false}>
        <section className="programView">
          <Draft />
        </section>
        <aside className="capsule">
          <button type="button">切换窗口</button>
        </aside>
      </Surface>
    );
    const app = render(view(null, "split"));
    const field = app.container.querySelector("textarea")!;
    fireEvent.change(field, { target: { value: "记下旅途第一站" } });
    field.focus();
    field.setSelectionRange(2, 5, "backward");
    app.rerender(view(null, "fullscreen"));
    expect(document.activeElement).toBe(field);
    for (const [target, doc] of [
      [other.body, other],
      [null, document],
    ] as const) {
      field.ownerDocument.querySelector("button")!.focus();
      app.rerender(view(target, target ? "window" : "split"));
      expect(doc.activeElement).toBe(field);
      expect(doc.querySelector("textarea")).toBe(field);
      expect(field.value).toBe("记下旅途第一站");
      expect(field.selectionStart).toBe(2);
      expect(field.selectionEnd).toBe(5);
      expect(field.selectionDirection).toBe("backward");
      expect(field.closest(".dreamSlot")?.getAttribute("data-mode")).toBe(
        target ? "window" : "split",
      );
      expect(mounts).toBe(1);
    }
    app.unmount();
  } finally {
    frame.remove();
  }
});
