// This sample counts segments in memory. It does not save or upload samples.
type State = { sessions?: Record<string, string>; count?: number; note?: string };
const labels = { microphone: "麦克风", camera: "摄像头", screen: "屏幕共享" };
export function view(state: State = {}) {
  const actions = Object.entries(labels).flatMap(([device, name]) =>
    state.sessions?.[device]
      ? [{ id: device, label: `停止${name}` }]
      : [
          { id: device, label: `${name} · 前台` },
          { id: `${device}.bg`, label: `${name} · 允许申请后台` },
        ],
  );
  return {
    title: "会话采集测试",
    text: `${state.note ?? "仅统计收到的片段，离开后不保存。"} · ${state.count ?? 0} 段`,
    actions,
  };
}
export function interact(id: string, state: State) {
  const [device, mode] = id.split(".");
  const session = state.sessions?.[device];
  return {
    call: session
      ? { name: "capture.stop", version: 1, input: { session } }
      : { name: "capture.start", version: 1, input: { device, background: mode === "bg" } },
  };
}
export function receive(
  { name, value }: { name: string; value: { error?: string; device?: string; session?: string } },
  state: State,
) {
  if (value.error) return { state: { ...state, note: value.error } };
  if (name === "capture.chunk") return { state: { ...state, count: (state.count ?? 0) + 1 } };
  const sessions = { ...state.sessions };
  if (value.device && value.session) {
    if (name === "capture.start") sessions[value.device] = value.session;
    if (name === "capture.ended" && sessions[value.device] === value.session)
      delete sessions[value.device];
  }
  return {
    state: { ...state, sessions, note: Object.keys(sessions).length ? "正在采集" : "采集已停止" },
  };
}
