type State = { note?: string; revision?: string; resource?: string; writes?: number };
const object = "b9ac75d3-8bb8-4637-b814-84b62f53aa01";
export function connect() {
  return { state: {} };
}
export function interact(id: string, state: State, _env: unknown, text = "") {
  const [kind, resource] = id.split(".");
  if (!resource) return { state };
  const operation =
    kind === "get"
      ? { kind, object }
      : {
          kind,
          object,
          value: { text },
          parent: state.resource === resource ? (state.revision ?? null) : null,
        };
  return {
    state: { resource, writes: state.writes },
    call: { name: "records.request", version: 1, input: { resource, operation } },
  };
}
export function receive(
  reply: { value: { revision?: string; value?: { text?: string }; error?: string } },
  state: State,
) {
  const result = reply.value;
  const note =
    result.error === "NOT_FOUND"
      ? "暂无记录，可直接新建。"
      : result.error
        ? `未完成 · ${result.error}`
        : (result.value?.text ?? "已保存。");
  return { state: { ...state, note, revision: result.revision, writes: (state.writes ?? 0) + 1 } };
}
export function view(state: State) {
  return {
    title: "旅途行囊",
    text:
      state.note ??
      "先读取需要修改的记录，再写下旅途见闻。同步手记和私人旅途记录都使用设备端加密。",
    input: { label: "旅途见闻", limit: 2048, revision: state.writes ?? 0 },
    actions: [
      { id: "get.draft", label: "读取本地草稿" },
      { id: "put.draft", label: "保存在本机" },
      { id: "get.notes", label: "读取同步手记" },
      { id: "put.notes", label: "同步手记" },
      { id: "get.privateNotes", label: "读取私人记录" },
      { id: "put.privateNotes", label: "保存私人记录" },
    ],
  };
}
