// @vitest-environment jsdom
import { FluentProvider, webLightTheme } from "@fluentui/react-components";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import notes from "../../../platform/fixtures/programs/notes/dream.json";
import * as frontend from "../../../platform/fixtures/programs/notes/frontend/main";
import type { Account, Listing } from "../../../platform/sdk/src/client";
import type { Program } from "../../../platform/sdk/src/program";
import { ProgramView } from "./ProgramView";
import { enter } from "./PushBridge";

const rpc = vi.hoisted(() => vi.fn());
const host = vi.hoisted(() => ({ platform: "web" }));
vi.mock("./connection", () => ({
  native: false,
  windowsClient: false,
  get hostPlatform() {
    return host.platform;
  },
  hotelReachable: () => false,
  rpc,
  post: vi.fn(),
}));
const stream = vi.hoisted(() => vi.fn());
vi.mock("./EditionStream", () => ({
  watchEdition: (_binding: unknown, receive: (event: unknown) => void) => {
    stream.mockImplementation(receive);
    return () => stream.mockReset();
  },
}));

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  rpc.mockReset();
  host.platform = "web";
});

function openNotes() {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
  const rows = ["a", "b", "c", "d"];
  const methods: string[] = [];
  const reads: string[] = [];
  const routes: unknown[] = [];
  const terminated = vi.fn();
  let pending: ((error?: string) => void) | undefined;
  // Run the example's TS frontend with manually completed worker replies.
  // The local binding is read-only in this fixture.
  class TestWorker {
    onmessage?: (event: { data: { id: number; error?: string; result?: unknown } }) => void;
    terminate() {
      pending = undefined;
      terminated();
    }
    postMessage({ id, method, args }: { id: number; method: string; args: unknown[] }) {
      methods.push(method);
      if (method === "view") routes.push(args[2]);
      const finish = (error?: string) => {
        const result = error
          ? undefined
          : method === "init"
            ? true
            : method === "connect"
              ? frontend.connect()
              : method === "receive"
                ? frontend.receive(args[0] as Parameters<typeof frontend.receive>[0])
                : frontend.view(args[0] as Parameters<typeof frontend.view>[0]);
        this.onmessage?.({ data: { id, error, result } });
      };
      if (method === "init" || method === "view") pending = finish;
      else finish();
    }
  }
  vi.stubGlobal("Worker", TestWorker);
  vi.stubGlobal("matchMedia", () => Object.assign(new EventTarget(), { matches: false }));
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      disconnect() {}
      unobserve() {}
    },
  );
  rpc.mockImplementation(async (op: string, call: { method: string; name?: string }) => {
    if (op === "local") {
      if (call.method === "attach") return { channel: "notes", actions: notes.actions };
      if (call.method === "detach") return {};
      if (call.method === "invoke" && call.name === "notes.list") {
        reads.push(call.name);
        return { value: { lines: rows, notice: "" }, revision: 4 };
      }
    }
    throw Error("Unexpected request");
  });
  const entry = { id: "notes", title: "随行笔记", digest: "sample" } as Listing;
  const account = { id: "user", instance: "hotel", product: "traveler" } as Account;
  const program = notes as unknown as Program;
  const notification = {
    id: "note",
    path: "/notes",
    label: "提醒",
    kinds: ["instant" as const],
    layers: [notes.defaultFrontend],
  };
  const send = () =>
    act(() =>
      enter(account, {
        id: "test",
        category: notification.id,
        dream: entry.id,
        digest: entry.digest,
        epoch: 1,
      }),
    );
  const quit = vi.fn();
  const renew = vi.fn(async (_draft?: string) => {});
  const mounted = render(
    <FluentProvider theme={webLightTheme}>
      <ProgramView
        account={account}
        entry={entry}
        identity={{
          dream: entry.id,
          digest: entry.digest,
          epoch: 1,
          version: notes.version,
          hostSdkVersion: "0.5.1",
        }}
        program={{ ...program, notifications: [notification] }}
        local={{ owner: "owner", session: "session" }}
        backHandlers={new Map()}
        closers={new Map()}
        peerOpen={vi.fn()}
        quit={quit}
        renew={renew}
      />
    </FluentProvider>,
  );
  const reply = async (error?: string) => {
    const finish = pending;
    if (!finish) throw Error("No pending worker reply");
    pending = undefined;
    await act(async () => finish(error));
  };
  return { reply, methods, reads, routes, send, terminated, quit, renew, unmount: mounted.unmount };
}

const opened = ["init", "connect", "receive", "view"];
const notify = () => fireEvent(window, new Event("hotel-notification"));

it.each(["script", "wait"])(
  "reopens notes only on manual retry after two %s startup timeouts",
  async (source) => {
    const notes = openNotes();
    for (const attempt of [1, 2]) {
      expect(screen.queryByRole("alert")).toBeNull();
      expect(screen.getByText("正在打开梦境")).toBeTruthy();
      if (source === "script") await notes.reply("EXECUTION_TIMEOUT");
      else {
        await act(async () => {
          await vi.advanceTimersByTimeAsync(11999);
        });
        expect(screen.queryByRole("alert")).toBeNull();
        await act(async () => {
          await vi.advanceTimersByTimeAsync(1);
        });
      }
      const alert = screen.getByRole("alert").textContent;
      expect(alert).toContain("梦境响应超时");
      expect(alert).toContain(
        source === "script" ? "打开梦境时脚本执行超过时限" : "打开梦境时未及时收到回复",
      );
      expect(alert).toContain(attempt === 1 ? "请稍后重试" : "已重试 1 次");
      expect(notes.terminated).toHaveBeenCalledTimes(attempt);
      notify();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(12000);
      });
      expect(notes.methods).toEqual(Array(attempt).fill("init"));
      expect(notes.reads).toEqual([]);
      fireEvent.click(screen.getByRole("button", { name: "重试" }));
    }
    await notes.reply();
    await notes.reply();
    expect(notes.methods).toEqual(["init", "init", ...opened]);
    expect(notes.reads).toEqual(["notes.list"]);
    expect(screen.getByText(/4\. d/)).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
  },
);

it("does not attribute a host timeout to the guest or expose host details", async () => {
  const notes = openNotes();
  rpc.mockRejectedValueOnce(Error("EXECUTION_TIMEOUT"));
  await notes.reply();
  expect(screen.getByRole("alert").textContent).toBe("梦境响应超时，已停止当前界面。");
  expect(notes.methods).toEqual(["init"]);
  expect(notes.reads).toEqual([]);
});

it.each([false, true])(
  "renders notes once with notification during init = %s",
  async (duringInit) => {
    const notes = openNotes();
    if (duringInit) notes.send();
    await notes.reply();
    expect(notes.methods).toEqual(opened);
    await notes.reply();
    expect(notes.methods).toEqual(opened);
    expect(notes.routes).toEqual([duringInit ? { path: "/notes", category: "note" } : undefined]);
    expect(notes.reads).toEqual(["notes.list"]);
    expect(screen.getByText(/4\. d/)).toBeTruthy();
  },
);

it("coalesces real refreshes during the first view without repeating notes.list", async () => {
  const notes = openNotes();
  await notes.reply();
  notes.send();
  notify();
  await notes.reply();
  await notes.reply();
  expect(notes.methods).toEqual([...opened, "view"]);
  expect(notes.routes).toEqual([undefined, { path: "/notes", category: "note" }]);
  expect(notes.reads).toEqual(["notes.list"]);
  expect(screen.getByText(/4\. d/)).toBeTruthy();
});

it.each(["worker", "watchdog"])(
  "preserves the first %s timeout until a manual retry",
  async (source) => {
    const notes = openNotes();
    await notes.reply();
    notify();
    if (source === "worker") await notes.reply("EXECUTION_TIMEOUT");
    else
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1000);
      });
    notify();
    expect(screen.getByRole("alert").textContent).toContain("梦境响应超时");
    expect(screen.getByRole("alert").textContent).toContain("显示内容");
    expect(screen.getByRole("alert").textContent).toContain("请先核对结果");
    expect(notes.terminated).toHaveBeenCalledTimes(1);
    expect(notes.methods).toEqual(opened);
    fireEvent.click(screen.getByRole("button", { name: "重试" }));
    await notes.reply();
    await notes.reply();
    expect(notes.methods).toEqual([...opened, ...opened]);
    expect(notes.reads).toEqual(["notes.list", "notes.list"]);
    expect(screen.getByText(/4\. d/)).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
  },
);

it("drops queued redraws when the window closes during the first view", async () => {
  const notes = openNotes();
  await notes.reply();
  notify();
  notes.unmount();
  notify();
  await act(async () => {
    await vi.advanceTimersByTimeAsync(1000);
  });
  expect(notes.terminated).toHaveBeenCalledTimes(1);
  expect(notes.methods).toEqual(opened);
  expect(notes.reads).toEqual(["notes.list"]);
  expect(rpc.mock.calls.filter(([, body]) => body.method === "detach")).toHaveLength(1);
});

it("keeps a draft editable across keyboard resizes while blocking actions until the view settles", async () => {
  host.platform = "android";
  const notes = openNotes();
  const slot = screen.getByRole("article").parentElement!;
  slot.classList.add("dreamSlot");
  slot.dataset.mode = "fullscreen";
  let height = 840;
  vi.spyOn(slot, "getBoundingClientRect").mockImplementation(() => new DOMRect(0, 0, 393, height));
  const resize = (h: number) => {
    height = h;
    fireEvent.resize(window);
  };
  await notes.reply();
  await notes.reply();
  const field = () => screen.getByRole<HTMLInputElement>("textbox", { name: "写一条便笺" });
  const input = field();
  const save = screen.getByRole<HTMLButtonElement>("button", { name: "保存到本机" });
  input.focus();
  resize(481);
  expect(input.readOnly).toBe(false);
  expect(save.disabled).toBe(true);
  fireEvent.input(input, { target: { value: "a" } });
  fireEvent.click(save);
  resize(180);
  expect(input.disabled).toBe(true);
  resize(440);
  await notes.reply();
  expect(field()).toBe(input);
  expect(input.disabled).toBe(false);
  expect(input.readOnly).toBe(false);
  expect(save.disabled).toBe(true);
  expect(input.value).toBe("a");
  input.focus();
  fireEvent.input(input, { target: { value: "ab" } });
  await notes.reply();
  expect(document.activeElement).toBe(input);
  expect(field().value).toBe("ab");
  expect(save.disabled).toBe(false);
  expect(notes.methods).toEqual([...opened, "view", "view"]);
  expect(notes.reads).toEqual(["notes.list"]);

  notify();
  resize(460);
  expect(input.readOnly).toBe(true);
  expect(save.disabled).toBe(true);
  await notes.reply();
  expect(input.readOnly).toBe(false);
  expect(save.disabled).toBe(true);
  await notes.reply();
  expect(save.disabled).toBe(false);
  expect(field().value).toBe("ab");
});

async function draftedNotes() {
  const notes = openNotes();
  await notes.reply();
  await notes.reply();
  const input = screen.getByRole<HTMLInputElement>("textbox", { name: "写一条便笺" });
  fireEvent.input(input, { target: { value: "待保存的内容" } });
  return { ...notes, input };
}

it("deduplicates upgrade notices, stops new guest actions and lets a revocation win", async () => {
  const running = await draftedNotes();
  const notice = { state: "UPDATE_AVAILABLE", epoch: 1, target: "b".repeat(64) };
  act(() => {
    stream(notice);
    stream(notice);
  });
  expect(screen.getAllByText("有新版本，可稍后更新")).toHaveLength(1);
  expect(running.terminated).not.toHaveBeenCalled();
  expect(running.renew).not.toHaveBeenCalled();
  act(() => {
    stream({ ...notice, state: "UPDATE_REQUIRED" });
    stream({ ...notice, state: "UPDATE_REQUIRED" });
  });
  expect(running.terminated).toHaveBeenCalledOnce();
  expect(running.input.value).toBe("待保存的内容");
  fireEvent.click(screen.getByRole("button", { name: "保存到本机" }));
  expect(running.methods).toEqual(opened);
  act(() => {
    stream({ state: "VERSION_REVOKED" });
  });
  await act(async () => {
    await vi.advanceTimersByTimeAsync(31000);
  });
  expect(running.renew).not.toHaveBeenCalled();
  expect(running.quit).toHaveBeenCalledOnce();
  expect(running.reads).toEqual(["notes.list"]);
});

it("preserves an input through refusal and only retries after a new gesture", async () => {
  const running = await draftedNotes();
  running.renew.mockRejectedValueOnce(Error("DREAM_TERMS_REQUIRED"));
  act(() => {
    stream({ state: "UPDATE_REQUIRED" });
  });
  await act(async () => {
    await vi.advanceTimersByTimeAsync(30001);
  });
  expect(running.renew).toHaveBeenCalledExactlyOnceWith("待保存的内容");
  expect(screen.getByRole("alert").textContent).toMatch(/确认本版梦境协议/);
  expect(running.input.value).toBe("待保存的内容");
  await act(async () => {
    await vi.advanceTimersByTimeAsync(30001);
  });
  expect(running.renew).toHaveBeenCalledOnce();
  await act(async () => {
    fireEvent.click(screen.getByText("重新打开"));
  });
  expect(running.renew).toHaveBeenNthCalledWith(2, "待保存的内容");
  expect(running.methods).toEqual(opened);
});

it("wakes a server check at the deadline and never treats the local clock as authority", async () => {
  const running = await draftedNotes();
  const deadline = Math.floor(Date.now() / 1000) + 2;
  const next = { state: "UPDATE_AVAILABLE", epoch: 1, target: "b".repeat(64), deadline };
  const probe = vi.fn(async () => ({ state: "CURRENT", epoch: 1 }));
  rpc.mockImplementationOnce(probe);
  act(() => {
    stream(next);
  });
  expect(running.terminated).not.toHaveBeenCalled();
  await act(async () => {
    await vi.advanceTimersByTimeAsync(2100);
  });
  expect(probe).toHaveBeenCalledOnce();
  expect(screen.queryByText("重新打开")).toBeNull();
  expect(running.terminated).not.toHaveBeenCalled();
  expect(running.input.value).toBe("待保存的内容");
});
