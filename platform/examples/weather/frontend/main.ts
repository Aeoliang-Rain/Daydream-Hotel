type State = { text?: string; channel?: string };
export function view(state: State = {}) {
  return {
    title: "云层观测站",
    text: state.text ?? "选择一个已批准的气象数据源。",
    actions: state.channel
      ? [
          { id: "read", label: "接收下一条" },
          { id: "close", label: "断开" },
        ]
      : [
          { id: "traveler", label: "我的气象站" },
          { id: "instance", label: "酒店预报" },
          { id: "developer", label: "示例预报" },
          { id: "alerts", label: "订阅我的公告" },
        ],
  };
}
export function interact(id: string, state: State = {}) {
  if (id === "read" || id === "close")
    return { call: { name: `net.${id}`, version: 1, input: { channel: state.channel } } };
  return {
    call: {
      name: "net.request",
      version: 1,
      input: {
        service: id === "alerts" ? "bulletin" : "forecast",
        provider: id === "alerts" ? "traveler" : id,
      },
    },
  };
}
export function receive(
  { value }: { value: State & { error?: string; done?: boolean; pending?: boolean } },
  state: State = {},
) {
  if (value.error) return { state: { text: `未取得天气数据 · ${value.error}` } };
  const channel = value.done ? undefined : (value.channel ?? state.channel);
  return {
    state: {
      channel,
      text:
        value.text?.slice(0, 4000) ??
        (value.pending ? "还没有新公告" : channel ? "已连接，等待公告" : "已断开"),
    },
  };
}
