import { intent } from "@daydream/sdk/guest";
type State = { session?: string; note: string; packets: number; size: number; total: number };
export function connect() {
  return { state: { note: "仅在前台测量，离开后自动停止。", packets: 0, size: 0, total: 0 } };
}
export function interact(id: string, state: State) {
  if (id === "start" && !state.session) return { call: intent("meter.begin") };
  if (id === "stop" && state.session) return { call: intent("meter.end", { session: state.session }) };
  return {};
}
export function receive(
  {
    name,
    value,
  }: {
    name: string;
    value: {
      session?: string;
      reason?: string;
      error?: string;
      result?: Pick<State, "packets" | "total" | "size">;
    };
  },
  state: State,
) {
  if (
    (name === "capture.result" || name === "capture.ended") &&
    (!state.session || state.session !== value.session)
  )
    return {};
  if (value.error) return { state: { ...state, note: value.error } };
  if (name === "meter.begin")
    return { state: { session: value.session, packets: 0, size: 0, total: 0, note: "正在测量" } };
  if (name === "capture.result") return { state: { ...state, ...value.result } };
  if (name === "capture.ended" || name === "meter.end")
    return { state: { ...state, session: "", note: "已停止" } };
  return {};
}
export function view(state: State) {
  return {
    title: "声音邮戳",
    text: `${state.note} · 已处理 ${state.packets} 段 · 最近 ${state.size} 字节 · 共 ${state.total} 字节`,
    actions: state.session
      ? [{ id: "stop", label: "停止测量" }]
      : [{ id: "start", label: "开始测量" }],
  };
}
