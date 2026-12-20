import { type Reply, request } from "./bindings.ts";
type Scan = { total: number; done: number; lines: number; active: boolean; error?: string };
export function connect() {
  return { state: { total: 0, done: 0, lines: 0, active: false } };
}
export function interact(id: string) {
  if (id === "choose") {
    const { call } = request("scan.begin", { file: "" });
    return { call: { ...call, temporaryFile: true } };
  }
  if (id === "step") return request("scan.step", {});
  if (id === "cancel") return request("scan.cancel", {});
  return {};
}
export function receive(reply: Reply, state: Scan) {
  if ("error" in reply) return { state: { ...state, error: reply.error } };
  return { state: reply.value };
}
export function view(state: Scan) {
  return {
    title: "潮汐读数",
    text: state.error
      ? `处理失败（${state.error}）`
      : state.total
        ? `已读 ${state.done} / ${state.total} 字节 · ${state.lines} 个换行符${state.active ? "" : " · 已释放临时文件"}`
        : "选择一份小文件，按段统计换行符。每次最多读取 1,536 字节，随时可取消。",
    actions: state.active
      ? [
          { id: "step", label: "读取下一段" },
          { id: "cancel", label: "取消并释放" },
        ]
      : [{ id: "choose", label: "选择临时文件" }],
  };
}
