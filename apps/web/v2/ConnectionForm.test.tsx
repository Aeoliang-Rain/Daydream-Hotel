// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ConnectionForm } from "./ConnectionForm";
import { normal } from "./NativeAccounts";
import { post } from "./connection";
import { decodeInvite, encodeInvite, inviteFields } from "./connectionInvite";
import { NativeEntry } from "./native";

vi.mock("./connection", () => ({
  native: true,
  windowsClient: false,
  hostPlatform: "windows",
  initialAccount: async () => "new",
  post: vi.fn(),
  rpc: vi.fn(),
}));

const product = import.meta.env.VITE_PRODUCT ?? "traveler";
const entry = "https://hotel.example";
const proxy = "https://proxy.example:8443";
const headers = {
  "X-Hotel-Product": product,
  "X-Route-Group": "green",
  Cookie: "ddh_route=hotel; route_group=teal",
};
const draft = { entry, proxy, headers };
const policy = {
  entry,
  proxies: [proxy],
  headers: ["X-Hotel-Product", "X-Route-Group"],
  cookies: ["ddh_route", "route_group"],
};
const invitation = encodeInvite(inviteFields(draft, product), product);
const simple = encodeInvite([{ kind: "entry", name: "酒店入口", value: entry }], product);
const clipboard = { read: vi.fn(), readText: vi.fn(), writeText: vi.fn() };
const previous = Object.getOwnPropertyDescriptor(navigator, "clipboard");
const fetchSpy = vi.fn();

beforeEach(() => {
  vi.stubGlobal("fetch", fetchSpy);
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: clipboard });
  clipboard.writeText.mockResolvedValue(undefined);
});
afterEach(() => {
  cleanup();
  if (previous) Object.defineProperty(navigator, "clipboard", previous);
  else Reflect.deleteProperty(navigator, "clipboard");
  vi.unstubAllGlobals();
  vi.resetAllMocks();
});
function button(name: string) {
  return screen.getByRole("button", { name }) as HTMLButtonElement;
}
function input(label: string) {
  return screen.getByLabelText(label) as HTMLInputElement;
}
function type(label: string, value: string) {
  fireEvent.change(input(label), { target: { value } });
}
function manual() {
  type("酒店服务入口", entry);
  fireEvent.click(screen.getByText("高级连接设置"));
  type("代理地址", proxy);
  type("自定义请求头与 Cookie（JSON）", JSON.stringify(headers));
}
function paste(text: string, label = "使用邀请") {
  fireEvent.click(button(label));
  fireEvent.paste(input("粘贴 Base64 邀请"), {
    clipboardData: { getData: (kind: string) => (kind === "text/plain" ? text : "") },
  });
}
function agree() {
  fireEvent.click(screen.getByRole("checkbox", { name: /我已核对目标和参数/ }));
}
function noNetwork() {
  expect(fetchSpy).not.toHaveBeenCalled();
  expect(clipboard.read).not.toHaveBeenCalled();
  expect(clipboard.readText).not.toHaveBeenCalled();
}

describe("manual and invitation drafts", () => {
  it("uses a bare URL and drops hand-entered private parameters when changing hotels", async () => {
    const connect = vi.fn();
    render(<ConnectionForm architecture="native" onConnect={connect} />);
    manual();
    type("酒店服务入口", "https://second.example");
    expect(input("代理地址").value).toBe("");
    expect(input("自定义请求头与 Cookie（JSON）").value).toBe("");
    fireEvent.click(button("连接酒店"));
    await waitFor(() =>
      expect(connect).toHaveBeenCalledWith({
        entry: "https://second.example",
        proxy: "",
        headers: {},
      }),
    );
  });

  it("generates only the checked fields, permits deselecting all, and never submits", async () => {
    const connect = vi.fn();
    render(<ConnectionForm architecture="native" onConnect={connect} />);
    manual();
    type(
      "自定义请求头与 Cookie（JSON）",
      JSON.stringify({ ...headers, "X-Private-Key": "private" }),
    );
    fireEvent.click(button("生成邀请"));
    expect(screen.queryByText(/private/i)).toBeNull();
    expect(screen.getByText(/已选 1 \/ 6/)).toBeTruthy();
    fireEvent.click(button("显示邀请文本"));
    expect(input("Base64 邀请文本").value).toBe(simple);
    fireEvent.click(button("全选"));
    fireEvent.click(button("显示邀请文本"));
    expect(input("Base64 邀请文本").value).toBe(invitation);
    fireEvent.click(screen.getByRole("checkbox", { name: /X-Route-Group/ }));
    fireEvent.click(screen.getByRole("checkbox", { name: /Cookie route_group/ }));
    expect(screen.queryByLabelText("Base64 邀请文本")).toBeNull();
    await act(async () => fireEvent.click(button("复制邀请")));
    // A synthetic click can never cause a system clipboard write.
    expect(clipboard.writeText).not.toHaveBeenCalled();
    fireEvent.click(button("显示邀请文本"));
    const text = input("Base64 邀请文本").value;
    expect(decodeInvite(text, product)).toEqual({
      entry,
      proxy,
      headers: { "X-Hotel-Product": product, Cookie: "ddh_route=hotel" },
    });
    fireEvent.click(button("全不选"));
    expect(screen.queryByRole("button", { name: "复制邀请" })).toBeNull();
    expect(screen.getByText("请至少选择一项。")).toBeTruthy();
    fireEvent.click(button("仅入口"));
    fireEvent.click(button("显示邀请文本"));
    expect(input("Base64 邀请文本").value).toBe(simple);
    fireEvent.click(button("返回连接设置"));
    expect(input("代理地址").value).toBe(proxy);
    expect(connect).not.toHaveBeenCalled();
    noNetwork();
  });

  it("does not merge with a previous private draft or reveal imported values, and cancel restores it", () => {
    const connect = vi.fn();
    render(<ConnectionForm architecture="native" onConnect={connect} />);
    manual();
    type("酒店服务入口", "https://previous.example");
    type("代理地址", "https://private@proxy.example");
    type("自定义请求头与 Cookie（JSON）", '{"X-Private-Key":"private"}');
    paste(invitation);
    expect(input("酒店服务入口").value).toBe(entry);
    expect(screen.getByText(/Cookie route_group/)).toBeTruthy();
    expect(document.body.textContent).not.toMatch(/teal|green|private/);
    expect(screen.queryByLabelText("自定义请求头与 Cookie（JSON）")).toBeNull();
    expect(button("确认并连接").disabled).toBe(true);
    fireEvent.click(button("查看或编辑参数"));
    expect(input("代理地址").value).toBe(proxy);
    expect(JSON.parse(input("自定义请求头与 Cookie（JSON）").value)).toEqual(headers);
    fireEvent.click(button("取消邀请"));
    expect(input("酒店服务入口").value).toBe("https://previous.example");
    expect(input("代理地址").value).toBe("https://private@proxy.example");
    expect(input("自定义请求头与 Cookie（JSON）").value).toBe('{"X-Private-Key":"private"}');
    paste("bad invitation");
    expect(screen.getByRole("alert").textContent).toContain("原有配置保持不变");
    fireEvent.click(button("取消粘贴"));
    expect(input("酒店服务入口").value).toBe("https://previous.example");
    expect(connect).not.toHaveBeenCalled();
    noNetwork();
  });

  it("requires a new confirmation after any edit and never fills an omitted field from an older draft", async () => {
    const connect = vi.fn();
    render(<ConnectionForm architecture="native" onConnect={connect} />);
    manual();
    paste(
      encodeInvite(
        inviteFields(draft, product).filter((f) => f.kind === "cookies"),
        product,
      ),
    );
    expect(input("酒店服务入口").value).toBe("");
    expect(button("确认并连接").disabled).toBe(true);
    type("酒店服务入口", "https://new.example");
    agree();
    expect(button("确认并连接").disabled).toBe(false);
    type("酒店服务入口", "https://another.example");
    expect(button("确认并连接").disabled).toBe(true);
    agree();
    fireEvent.click(button("查看或编辑参数"));
    type("自定义请求头与 Cookie（JSON）", '{"Cookie":"route_group=red"}');
    expect(button("确认并连接").disabled).toBe(true);
    agree();
    paste(simple, "粘贴其他邀请");
    expect(button("确认并连接").disabled).toBe(true);
    expect(screen.queryByText(/Cookie route_group/)).toBeNull();
    expect(connect).not.toHaveBeenCalled();
    agree();
    await act(async () => fireEvent.click(button("确认并连接")));
    expect(connect).toHaveBeenCalledWith({ entry, proxy: "", headers: {} });
    expect(connect).toHaveBeenCalledTimes(1);
    noNetwork();
  });

  it("shows the full destination and blocks submitting an invalid edit", () => {
    const connect = vi.fn();
    const longEntry = "https://hotel.example.long-routing-label.example";
    render(<ConnectionForm architecture="native" onConnect={connect} />);
    paste(encodeInvite([{ kind: "entry", name: "酒店入口", value: longEntry }], product));
    expect(screen.getByText(/实际连接目标/).textContent).toContain(longEntry);
    agree();
    type("酒店服务入口", "https://incorrect.example/private");
    expect(screen.getByRole("alert").textContent).toContain("酒店入口");
    expect(button("确认并连接").disabled).toBe(true);
    expect((screen.getByRole("checkbox") as HTMLInputElement).disabled).toBe(true);
    type("酒店服务入口", "https://another.example");
    expect(button("确认并连接").disabled).toBe(true);
    expect(connect).not.toHaveBeenCalled();
    noNetwork();
  });

  it("does not display raw transport exceptions after an unsuccessful connection", async () => {
    const connect = vi.fn().mockRejectedValue(Error("private transport text"));
    render(<ConnectionForm architecture="native" onConnect={connect} />);
    paste(simple);
    agree();
    await act(async () => fireEvent.click(button("确认并连接")));
    expect(screen.getByRole("alert").textContent).not.toContain("private");
    expect(input("酒店服务入口").value).toBe(entry);
    fireEvent.click(button("取消邀请"));
    expect(input("酒店服务入口").value).toBe("");
    noNetwork();
  });

  it("clears a stale server error on a new draft and submits once while the probe is pending", async () => {
    let finish: () => void = () => {};
    const pending = new Promise<void>((resolve) => {
      finish = resolve;
    });
    const connect = vi.fn(() => pending);
    render(<ConnectionForm architecture="native" onConnect={connect} error="旧连接失败" />);
    expect(screen.getByText("旧连接失败")).toBeTruthy();
    paste(simple);
    expect(screen.queryByText("旧连接失败")).toBeNull();
    const form = button("确认并连接").form;
    if (!form) throw Error("missing connection form");
    fireEvent.submit(form);
    expect(connect).not.toHaveBeenCalled();
    agree();
    fireEvent.submit(form);
    fireEvent.submit(form);
    expect(connect).toHaveBeenCalledTimes(1);
    await act(async () => {
      finish();
      await pending;
    });
    noNetwork();
  });

  it("forwards the reviewed draft to native connect, never directly to login or profile updates", async () => {
    const account = vi.fn();
    vi.mocked(post).mockImplementation(async (path) => {
      if (path === "accounts") return { desktop: false, profiles: [], exit: "ask" };
      if (path === "connect") return { modes: ["external"], channel: "preview" };
      throw Error("unexpected transport");
    });
    render(<NativeEntry onChange={account} />);
    await waitFor(() => expect(button("使用邀请").disabled).toBe(false));
    paste(invitation);
    expect(vi.mocked(post).mock.calls.some(([path]) => path !== "accounts")).toBe(false);
    agree();
    await act(async () => fireEvent.click(button("确认并连接")));
    expect(post).toHaveBeenCalledWith("connect", { ...draft, policy: normal });
    expect(screen.getByRole("heading", { name: "登录酒店" })).toBeTruthy();
    expect(account).not.toHaveBeenCalled();
    expect(vi.mocked(post).mock.calls.map(([path]) => path)).toEqual(["accounts", "connect"]);
    noNetwork();
  });
});

describe.each(["browser", "compatibility"] as const)("Web %s", (architecture) => {
  it("only suggests fields allowed by the site, including a cookie-only deployment", () => {
    const props = { architecture, site: "hotel" as const, onConnect: vi.fn() };
    const { rerender } = render(
      <ConnectionForm {...props} connection={{ ...policy, headers: [], cookies: ["ddh_route"] }} />,
    );
    const example = () => JSON.parse(input("自定义请求头与 Cookie（JSON）").placeholder);
    expect(example()).toEqual({ Cookie: "ddh_route=blue" });
    rerender(<ConnectionForm {...props} connection={{ ...policy, cookies: [] }} />);
    expect(example()).toEqual({ "X-Route-Group": "blue" });
    rerender(<ConnectionForm {...props} connection={{ ...policy, headers: [], cookies: [] }} />);
    expect(example()).toEqual({});
    expect(input("自定义请求头与 Cookie（JSON）").disabled).toBe(true);
    noNetwork();
  });
  it.each(["hotel", "universal"] as const)(
    "checks the %s scope before submitting the reviewed draft",
    async (site) => {
      const connect = vi.fn();
      const common = { architecture, site, onConnect: connect };
      const { rerender } = render(
        <ConnectionForm {...common} connection={{ ...policy, proxies: [] }} />,
      );
      expect(input("酒店服务入口").readOnly).toBe(true);
      if (architecture === "compatibility") expect(screen.getByText(/从站点连接酒店/)).toBeTruthy();
      else expect(screen.getByText(/浏览器内的酒店本地后端/)).toBeTruthy();
      paste(invitation);
      expect(screen.getByRole("alert").textContent).toMatch(/代理地址/);
      fireEvent.click(button("取消粘贴"));
      expect(input("代理地址").value).toBe("");
      rerender(<ConnectionForm {...common} connection={policy} />);
      paste(invitation);
      expect(connect).not.toHaveBeenCalled();
      noNetwork();
      agree();
      await act(async () => fireEvent.click(button("确认并连接")));
      expect(connect).toHaveBeenCalledWith(draft);
      expect(connect).toHaveBeenCalledTimes(1);
      rerender(
        <ConnectionForm {...common} connection={{ ...policy, entry: "https://other.example" }} />,
      );
      expect(screen.queryByText("邀请草稿")).toBeNull();
      expect(input("酒店服务入口").value).toBe("https://other.example");
      expect(input("自定义请求头与 Cookie（JSON）").value).toBe("");
      expect(input("代理地址").value).toBe("");
    },
  );

  it("offers a different HTTPS origin only to a universal directory, without navigation or route data", () => {
    const connect = vi.fn();
    const hint = vi.fn();
    const reset = vi.fn();
    const open = vi.fn();
    vi.stubGlobal("open", open);
    const props = {
      architecture,
      connection: policy,
      onConnect: connect,
      onOtherEntry: hint,
      onClearOtherEntry: reset,
    };
    const { rerender } = render(<ConnectionForm {...props} site="hotel" />);
    const other = "https://other.example";
    const text = encodeInvite(inviteFields({ ...draft, entry: other }, product), product);
    paste(text);
    expect(hint).not.toHaveBeenCalled();
    rerender(<ConnectionForm {...props} site="universal" />);
    fireEvent.click(screen.getByText("高级连接设置"));
    type("自定义请求头与 Cookie（JSON）", JSON.stringify(headers));
    paste(text);
    expect(hint.mock.calls).toEqual([[other]]);
    expect(screen.getByRole("alert").textContent).toContain("酒店入口");
    expect(document.body.textContent).not.toMatch(/green|teal/);
    reset.mockClear();
    const invalid = btoa(
      JSON.stringify({
        type: "ddh.connection",
        v: 1,
        entry: other,
        headers: Array.from({ length: 16 }, (_, index) => [`X-Route-${index}`, "blue"]),
        cookies: [["route", "extra"]],
      }),
    );
    fireEvent.paste(input("粘贴 Base64 邀请"), { clipboardData: { getData: () => invalid } });
    expect(reset).toHaveBeenCalledOnce();
    expect(hint).toHaveBeenCalledOnce();
    fireEvent.click(button("取消粘贴"));
    expect(reset).toHaveBeenCalledTimes(2);
    expect(input("酒店服务入口").value).toBe(entry);
    expect(input("自定义请求头与 Cookie（JSON）").value).toBe(JSON.stringify(headers));
    expect(connect).not.toHaveBeenCalled();
    expect(open).not.toHaveBeenCalled();
    noNetwork();
  });

  it("names the locked item without showing its value and never exposes disabled sharing choices", () => {
    const connect = vi.fn();
    const props = { architecture, onConnect: connect, site: "hotel" as const };
    const restricted = { ...policy, headers: ["X-Hotel-Product"] };
    const { rerender } = render(<ConnectionForm {...props} connection={restricted} />);
    paste(invitation);
    expect(screen.getByRole("alert").textContent).toContain("X-Route-Group");
    expect(screen.getByRole("alert").textContent).not.toContain("green");
    fireEvent.click(button("取消粘贴"));
    rerender(<ConnectionForm {...props} connection={policy} />);
    fireEvent.click(screen.getByText("高级连接设置"));
    type("自定义请求头与 Cookie（JSON）", JSON.stringify(headers));
    fireEvent.click(button("生成邀请"));
    fireEvent.click(button("全选"));
    expect(button("复制邀请")).toBeTruthy();
    rerender(<ConnectionForm {...props} connection={{ ...policy, cookies: ["ddh_route"] }} />);
    expect(screen.getByRole("alert").textContent).toContain("route_group");
    expect(screen.getByRole("alert").textContent).not.toContain("teal");
    expect(screen.queryByRole("button", { name: "复制邀请" })).toBeNull();
    expect(connect).not.toHaveBeenCalled();
    noNetwork();
  });

  it("rejects missing policy and proxy credentials before rendering site-supplied options", () => {
    const connect = vi.fn();
    const props = { architecture, onConnect: connect, site: "hotel" as const };
    const { rerender } = render(<ConnectionForm {...props} />);
    expect(screen.getByRole("alert")).toBeTruthy();
    rerender(
      <ConnectionForm
        {...props}
        connection={{ ...policy, proxies: ["https://name:private@proxy.example"] }}
      />,
    );
    expect(screen.getByRole("alert")).toBeTruthy();
    expect(document.body.textContent).not.toContain("private");
    expect(screen.queryByLabelText("酒店服务入口")).toBeNull();
    noNetwork();
  });

  it("keeps a fixed target for an entry-less invitation and checks new policy on submit", async () => {
    const connect = vi.fn();
    const props = { architecture, onConnect: connect, site: "hotel" as const };
    const { rerender } = render(<ConnectionForm {...props} connection={policy} />);
    const onlyCookie = inviteFields(draft, product).filter((field) => field.kind === "cookies");
    paste(encodeInvite(onlyCookie, product));
    expect(input("酒店服务入口").value).toBe(entry);
    agree();
    rerender(<ConnectionForm {...props} connection={{ ...policy, cookies: [] }} />);
    await act(async () => fireEvent.click(button("确认并连接")));
    expect(connect).not.toHaveBeenCalled();
    expect(
      screen.getAllByRole("alert").some((e) => e.textContent?.includes("Cookie")),
    ).toBeTruthy();
    noNetwork();
  });
});
