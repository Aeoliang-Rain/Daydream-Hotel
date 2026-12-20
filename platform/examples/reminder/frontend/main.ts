type State = { text?: string };
export function view(state: State = {}) {
  return {
    title: "窗边计时",
    text: state.text ?? "测试这台设备的提醒权限。",
    actions: [
      { id: "status", label: "检查权限" },
      { id: "send", label: "立即提醒" },
      { id: "schedule", label: "一分钟后提醒" },
      { id: "listScheduled", label: "查看计划" },
    ],
  };
}
export function interact(id: string) {
  const input =
    id === "listScheduled"
      ? {}
      : id === "schedule"
        ? { category: "timer", delay: 60 }
        : { category: "timer" };
  return { call: { name: `notifications.${id}`, version: 1, input } };
}
export function receive({ value }: { value: unknown }) {
  return { state: { text: JSON.stringify(value).slice(0, 340) } };
}
