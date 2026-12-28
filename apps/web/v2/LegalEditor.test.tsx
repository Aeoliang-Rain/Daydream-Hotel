import { FluentProvider, webLightTheme } from "@fluentui/react-components";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { LegalEditor, differences } from "./LegalEditor";
import { reviewFlows } from "./LegalEditorFlows";

const call = vi.hoisted(() => vi.fn());
vi.mock("./connection", () => ({ rpc: call }));
vi.mock("./LegalView", () => ({ PolicyView: () => <div>条款预览</div> }));

afterEach(() => {
  cleanup();
  call.mockReset();
});

it("reports moved clauses and changes in duplicate counts in original order", () => {
  expect(differences("首行\n甲\n乙\n末行", "首行\n乙\n甲\n末行")).toBe("− 甲\n− 乙\n+ 乙\n+ 甲");
  expect(differences("甲\n乙\n乙", "甲\n乙")).toBe("− 乙");
  expect(differences("甲\n乙", "甲\n乙\n乙")).toBe("+ 乙");
  expect(differences("甲\r\n乙", "甲\n乙")).toBe("");
});

const fields = [
  ["name", "服务名称"],
  ["operator", "运营主体"],
  ["role", "责任分工"],
  ["address", "联络地址"],
  ["support", "支持联络"],
  ["privacy", "隐私联络"],
  ["region", "适用地域"],
  ["service", "功能与平台"],
  ["age", "年龄与使用资格"],
  ["cost", "收费与配额"],
  ["leave", "退出与导出"],
  ["rights", "权利、举报与申诉渠道"],
  ["minors", "未成年人安排"],
  ["sensitive", "敏感信息"],
  ["public", "公开发布"],
  ["automated", "自动决策"],
  ["cookies", "设备与 Cookie"],
  ["push", "通知"],
  ["ai", "第三方 AI"],
  ["recipients", "接收方、分工、联络和保障"],
  ["crossBorder", "跨境依据及保障"],
];
const menu = [
  "正文类型",
  "语言",
  ...fields.map((pair) => pair[1]),
  "处理清单（1 至 20 项）",
  "复核实际权限及数据流",
];
const flows =
  "酒店账号、业务存储与备份 · 文件存储 local · 代码托管 false · 自助注册 true · 提醒渠道 ";
const editor = {
  base: 0,
  current: null,
  draft: null,
  editor: {
    fields,
    process: [
      ["code", "用途编号"],
      ["purpose", "处理目的"],
    ],
    template: { terms: "协议", privacy: "隐私" },
  },
  context: { flows, flowsDigest: "current-flow", receivers: [] },
  preview: { missing: menu },
};
function mount() {
  return render(
    <FluentProvider theme={webLightTheme}>
      <LegalEditor setupOnly />
    </FluentProvider>,
  );
}

it("opens setup and directs all 25 initial checklist links without treating unsaved defaults as errors", async () => {
  call.mockResolvedValue(editor);
  const { container } = mount();
  await screen.findByText("新草稿");
  await waitFor(() =>
    expect(document.activeElement).toBe(container.querySelector('[data-legal-field="name"]')),
  );
  expect(container.querySelectorAll('[aria-invalid="true"]')).toHaveLength(0);
  const actions = within(screen.getByRole("region", { name: "必填内容定位" })).getAllByRole(
    "button",
  );
  expect(actions).toHaveLength(25);
  fireEvent.click(screen.getByRole("button", { name: "收起" }));
  for (const button of actions) {
    fireEvent.click(button);
    const focused = document.activeElement as HTMLElement;
    expect(focused).not.toBe(button);
    const fieldLabel = button.textContent?.slice(3);
    if (fieldLabel === "正文类型") expect(focused.textContent).toBe("使用默认正文");
    else if (fieldLabel === "语言") expect((focused as HTMLInputElement).value).toBe("zh-CN");
    else if (fieldLabel?.startsWith("处理清单"))
      expect(focused).toBe(screen.getByLabelText(/用途编号/));
    else if (fieldLabel === "复核实际权限及数据流")
      expect(focused).toBe(screen.getByLabelText(/已对照实际权限/));
    else
      expect(focused.dataset.legalField).toBe(fields.find((pair) => pair[1] === fieldLabel)?.[0]);
  }
  const field = container.querySelector('[data-legal-field="name"]') as HTMLInputElement;
  fireEvent.change(field, { target: { value: "新酒店" } });
  fireEvent.click(screen.getByRole("button", { name: "定位：运营主体" }));
  expect(field.value).toBe("新酒店");
  expect(document.activeElement).toBe(container.querySelector('[data-legal-field="operator"]'));
});

it("keeps unrelated validation visible; empty lists and the custom language have live focus targets", async () => {
  call.mockResolvedValue({
    ...editor,
    base: 1,
    draft: {
      mode: "custom",
      language: "",
      facts: {},
      uses: [],
      reviewedFlows: "",
      terms: "",
      privacy: "",
    },
  });
  const { container } = mount();
  await screen.findByText(/第 1 次草稿/);
  fireEvent.click(screen.getByRole("button", { name: "定位：语言" }));
  expect(document.activeElement).toBe(screen.getByLabelText(/语言标识/));
  fireEvent.change(screen.getByLabelText(/语言标识/), { target: { value: "fr" } });
  expect(
    container.querySelector('[data-legal-field="operator"]')?.getAttribute("aria-invalid"),
  ).toBe("true");
  fireEvent.click(screen.getByRole("button", { name: /定位：处理清单/ }));
  expect(document.activeElement).toBe(screen.getByRole("button", { name: "新增用途" }));
});

it("acknowledges the first release immediately and after reopening without resubmitting", async () => {
  const published = { revision: 1, digest: "current" };
  call
    .mockResolvedValueOnce({ ...editor, base: 1, preview: { missing: [], snapshot: published } })
    .mockResolvedValueOnce({ published })
    .mockResolvedValueOnce({ ...editor, current: published });
  mount();
  await screen.findByText("条款预览");
  fireEvent.click(screen.getByLabelText(/已完成适用性/));
  fireEvent.click(screen.getByRole("button", { name: "发布本版条款" }));
  await screen.findByText(/酒店条款第 1 版已生效/);
  expect(screen.queryByText(/首次开店/)).toBeNull();
  cleanup();
  mount();
  await waitFor(() => expect(screen.getByText(/酒店条款第 1 版已生效/)).toBeTruthy());
  expect(call.mock.calls.filter(([cmd]) => cmd === "legalPublish")).toHaveLength(1);
});

it("presents local configuration, purpose and retention in Chinese without changing the source submitted", async () => {
  const draft = {
    mode: "default",
    language: "zh-CN",
    facts: {},
    uses: [
      {
        code: "abc",
        purpose: "保存草稿",
        fields: "文章",
        permissions: "写入",
        recipient: "作者",
        onlineDays: 2,
        archiveDays: 3,
      },
    ],
    reviewedFlows: "",
    terms: "",
    privacy: "",
  };
  call.mockResolvedValue({ ...editor, draft, base: 2 });
  const { container } = mount();
  await screen.findByText(/用途 1 · 保存草稿/);
  expect(container.textContent).toContain("在线 2 天，副本 3 天");
  expect(container.textContent).toContain("代码托管未启用");
  expect(container.textContent).not.toContain("false");
  fireEvent.click(screen.getByRole("button", { name: "展开技术详情" }));
  expect(container.textContent).toContain(flows);
  fireEvent.click(screen.getByRole("button", { name: "保存草稿并预览" }));
  await waitFor(() =>
    expect(call).toHaveBeenCalledWith("legalDraft", expect.objectContaining({ draft })),
  );
});

it("distinguishes a frontend-only declaration, expanded rights and unsupported flow details", () => {
  const example =
    '运行条件　{"platforms":["web"],"devices":["phone"],"windows":["split"],"orientation":["portrait"],"minWidth":240,"minHeight":380,"memoryMiB":8,"inputAny":["touch"],"required":[],"optional":[]}';
  expect(reviewFlows(example)).toContain("网页 · 手机 · 分栏");
  const extra = [
    '采集　[{"device":"microphone","background":true,"purpose":"会议"}]',
    '数据　diary · local · private · {"purpose":"记录","contents":["正文"]}',
    "操作　meter.packet · compute · meter",
    "网络接收方　天气 · cloud · https://example.test",
    "扩展　extra",
  ];
  const text = reviewFlows([example, ...extra].join("\n"));
  for (const label of [
    "麦克风",
    "申请后台采集",
    "本机、隐私信息",
    "记录 · 正文",
    "本机计算",
    "天气 经云端访问",
    "未识别",
  ])
    expect(text).toContain(label);
});

it("keeps setup editable if an existing publication no longer covers all recipients", async () => {
  call.mockResolvedValue({
    ...editor,
    current: { revision: 1, context: { receivers: ["original"] } },
    context: { ...editor.context, receivers: ["original", "additional"] },
  });
  mount();
  await screen.findByText(/更新酒店条款/);
  expect(screen.getByRole("button", { name: "保存草稿并预览" })).toBeTruthy();
  expect(screen.queryByText(/第 1 版已生效/)).toBeNull();
});
