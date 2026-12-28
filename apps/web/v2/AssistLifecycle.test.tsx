import { FluentProvider, webLightTheme } from "@fluentui/react-components";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { Account } from "../../../platform/sdk/src/client";
import type { SurfaceOwner, Task } from "./AssistProtocol";
import { AssistSurface } from "./AssistSurface";
import { registerSurface, viewSession } from "./AssistVisual";

const post = vi.hoisted(() => vi.fn());
vi.mock("./connection", () => ({ windowsClient: true, post }));

afterEach(() => {
  cleanup();
  post.mockReset();
  vi.restoreAllMocks();
});

function sample(kind: "open" | "visual"): Task {
  return {
    kind,
    id: crypto.randomUUID(),
    account: crypto.randomUUID(),
    dream: crypto.randomUUID(),
    grant: crypto.randomUUID(),
    digest: "a".repeat(64),
    epoch: 1,
    caller: "本机测试",
    expires: Math.floor(Date.now() / 1000) + 30,
    input: {},
  };
}

it("pausing releases a leased view once and unmount cancels the next pending poll", async () => {
  vi.spyOn(document, "hasFocus").mockReturnValue(true);
  const task = sample("open");
  const account = {
    id: task.account,
    product: "traveler",
    instance: "fixture",
    context: crypto.randomUUID(),
  } as Account;
  let first = true;
  let resumed: AbortSignal | undefined;
  let complete!: () => void;
  const open = vi.fn(
    () =>
      new Promise<void>((resolve) => {
        complete = resolve;
      }),
  );
  post.mockImplementation(async (_path, { op }, signal: AbortSignal) => {
    if (op === "list") return { viewsPaused: false };
    if (op === "takeView") {
      if (first) {
        first = false;
        return { task };
      }
      resumed = signal;
      return new Promise((resolve) =>
        signal.addEventListener("abort", () => resolve({}), { once: true }),
      );
    }
    if (op === "validateView") return { valid: true };
    return { ok: true };
  });
  const answers = () => post.mock.calls.filter(([, data]) => data.op === "answerView");
  const ui = render(
    <FluentProvider theme={webLightTheme}>
      <AssistSurface account={account} open={open} target={() => "示例"} />
    </FluentProvider>,
  );
  await waitFor(() => expect(open).toHaveBeenCalledOnce());
  fireEvent.click(screen.getByRole("button", { name: "暂停界面操作" }));
  await waitFor(() => expect(answers()).toHaveLength(1));
  const response = answers()[0]!;
  expect(response[1]).toEqual({ op: "answerView", id: task.id, status: "denied", value: null });
  expect(response[2].aborted).toBe(false);
  expect(response[3]).toBe(account.context);
  await act(async () => complete());
  expect(answers()).toHaveLength(1);
  fireEvent.click(await screen.findByRole("button", { name: "恢复界面操作" }));
  await waitFor(() => expect(resumed?.aborted).toBe(false));
  ui.unmount();
  expect(resumed?.aborted).toBe(true);
  expect(answers()).toHaveLength(1);
});

it("reuses one themed canvas across public updates and clears every rendered bitmap", async () => {
  vi.spyOn(document, "hasFocus").mockReturnValue(true);
  const task = sample("visual");
  const slot = document.createElement("div");
  slot.className = "dreamSlot";
  const host = document.createElement("div");
  slot.append(host);
  host.innerHTML =
    '<section data-public-display><h2>标题</h2><p>内容</p><div class="row"><button>继续</button></div></section>';
  document.body.append(slot);
  // JSDOM does not inherit provider custom properties. Supply the same
  // computed values the host receives from FluentProvider in the browser.
  const computed = window.getComputedStyle.bind(window);
  const palette = computed(host);
  const lookup = palette.getPropertyValue.bind(palette);
  vi.spyOn(palette, "getPropertyValue").mockImplementation((name) => {
    const key = name.slice(2) as keyof typeof webLightTheme;
    return name.startsWith("--") && Object.hasOwn(webLightTheme, key)
      ? String(webLightTheme[key])
      : lookup(name);
  });
  vi.spyOn(window, "getComputedStyle").mockImplementation((node, pseudo) =>
    node === host ? palette : computed(node, pseudo),
  );
  const elements = Array.from(host.querySelectorAll<HTMLElement>("h2,p,button"));
  elements.forEach((el, index) =>
    vi.spyOn(el, "getBoundingClientRect").mockReturnValue(new DOMRect(10, 40 * index, 180, 30)),
  );
  const original = Object.getOwnPropertyDescriptor(document, "elementFromPoint");
  Object.defineProperty(document, "elementFromPoint", {
    configurable: true,
    value: (_x: number, y: number) => elements[Math.floor(y / 40)],
  });
  const owner: SurfaceOwner = {
    ...task,
    host,
    model: { title: "标题", text: "内容", actions: [{ id: "ok", label: "继续" }] },
    draft: null,
    locked: () => false,
    taint: vi.fn(),
    act: vi.fn(),
  };
  const fonts: string[] = [];
  const applied: string[] = [];
  const context = {
    set font(value: string) {
      applied.push(value);
    },
    fillText: () => fonts.push(host.querySelector("canvas")?.className ?? ""),
    measureText: () => ({ width: 40 }),
    fillRect: vi.fn(),
    getImageData: vi.fn(),
    putImageData: vi.fn(),
  };
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(
    context as unknown as CanvasRenderingContext2D,
  );
  vi.spyOn(HTMLCanvasElement.prototype, "toDataURL").mockReturnValue(
    "data:image/png;base64,iVBORw==",
  );
  const append = vi.spyOn(host, "append");
  const unregister = registerSurface(owner);
  try {
    const session = viewSession();
    for (let i = 0; i < 5; i++) {
      owner.model.text = `第 ${i} 次更新`;
      await session.run(
        task,
        task.account,
        async () => {},
        async () => {},
        async () => false,
      );
    }
    expect(append).toHaveBeenCalledTimes(1);
    const canvas = host.querySelector("canvas");
    expect(canvas?.hidden).toBe(true);
    expect(canvas?.width).toBe(0);
    expect(canvas?.height).toBe(0);
    expect(applied).toEqual(Array(15).fill("inherit"));
    expect(fonts).toEqual(
      Array.from({ length: 5 }, () => ["assistTitle", "assistBody", "assistCaption"]).flat(),
    );
  } finally {
    unregister();
    expect(host.querySelector("canvas")).toBeNull();
    slot.remove();
    if (original) Object.defineProperty(document, "elementFromPoint", original);
    else Reflect.deleteProperty(document, "elementFromPoint");
  }
});
