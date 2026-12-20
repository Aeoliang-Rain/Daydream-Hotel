export function view(state: { status?: string } = {}) {
  return {
    title: "定位授权试用",
    text: state.status ?? "只显示定位状态，不显示或保存坐标。",
    actions: [
      { id: "once", label: "单次粗略定位" },
      { id: "precise", label: "单次精确定位" },
      { id: "foreground", label: "在前台连续定位" },
      { id: "background", label: "在酒店内后台定位" },
      { id: "stop", label: "停止定位" },
    ],
  };
}
export function interact(id: string) {
  const once = id === "once" || id === "precise";
  const name = id === "stop" ? "location.stop" : once ? "location.once" : "location.watch";
  const input =
    id === "stop"
      ? {}
      : once
        ? { mode: "once", precision: id === "precise" ? "precise" : "coarse" }
        : { mode: id, precision: "coarse", intervalMs: 6000, distanceMeters: 10 };
  return { call: { name, version: 1, input } };
}
export function receive({
  name,
  value,
}: {
  name: string;
  value: { error?: string; intervalMs?: number; stopped?: boolean; reason?: string };
}) {
  const status =
    value.error ??
    value.reason ??
    (value.stopped
      ? "定位已停止"
      : value.intervalMs
        ? `定位中，最短间隔 ${value.intervalMs} 毫秒`
        : name === "location.position"
          ? "收到一次位置更新"
          : "已完成一次定位");
  return { state: { status } };
}
