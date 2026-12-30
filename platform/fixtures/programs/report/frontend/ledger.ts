type State = { note?: string };
export function view(state: State) {
  return {
    title: "月报示例账本",
    text: state.note ?? "这份演示账本只使用样例数据。兼容性 Web 会在切换账号或退出时清空本次账本。",
    actions: [
      { id: "sample", label: "载入示例账目" },
      { id: "month", label: "查看十二月汇总" },
    ],
  };
}
export function interact(id: string) {
  if (id === "sample") return { call: { name: "report.sample", version: 1, input: {} } };
  if (id === "month") return { call: { name: "report.month", version: 1, input: { month: 12 } } };
  return {};
}
export function receive(reply: {
  value?: { count?: number; total?: number; loaded?: boolean };
  error?: string;
}) {
  const value = reply.value;
  const note = reply.error
    ? "本次未能读取汇总。"
    : value?.loaded
      ? "已载入示例，可以查询十二月汇总。"
      : "十二月共 " + value?.count + " 笔，合计 " + value?.total + " 元。";
  return { state: { note } };
}
