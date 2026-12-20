type State = {
  resource?: string;
  note?: string;
  revisions?: Record<string, string>;
  writes?: number;
};
const object = "b9ac75d3-8bb8-4637-b814-84b62f53aa01";
const spaces = [
  ["draft", "本机草稿", "local", "database"],
  ["notes", "同步手记", "cloud", "database"],
  ["privateNotes", "私人记录", "cloud", "database"],
  ["localDraw", "本机图纸", "local", "folder"],
  ["media", "同步图纸", "cloud", "folder"],
  ["privatePhotos", "私人照片", "cloud", "folder"],
];
function active(state: State) {
  return spaces.find(([name]) => name === state.resource) ?? spaces[0];
}
export function connect() {
  return { state: {} };
}
export function interact(id: string, state: State, _env: unknown, text = "") {
  if (id.startsWith("use.")) return { state: { ...state, resource: id.slice(4), note: undefined } };
  const [resource] = active(state);
  const revision = state.revisions?.[resource];
  const operation =
    id === "put"
      ? { kind: id, object, value: { text }, parent: revision ?? null }
      : { kind: id, object, revision: id === "get" || id === "preview" ? undefined : revision };
  return {
    state: { ...state, resource },
    call: { name: "records.request", version: 1, input: { resource, operation } },
  };
}
export function receive(
  reply: {
    value: {
      revision?: string;
      value?: { text?: string };
      shared?: number;
      removed?: boolean;
      error?: string;
    };
  },
  state: State,
) {
  const { error, revision, removed, value, shared } = reply.value;
  const [resource] = active(state);
  const revisions = { ...state.revisions };
  if (revision) revisions[resource] = revision;
  if (removed || error === "NOT_FOUND") delete revisions[resource];
  const note =
    error === "NOT_FOUND"
      ? "暂无内容，可以保存第一份。"
      : error === "MISSING_KEY"
        ? "当前设备缺少密钥。可从原设备为该版本补发。"
        : error
          ? `未完成 · ${error}`
          : removed
            ? "已删除。"
            : shared !== undefined
              ? `已同步至 ${shared} 台可信设备。`
              : (value?.text ?? "已完成。");
  return { state: { ...state, revisions, note, writes: (state.writes ?? 0) + 1 } };
}
export function view(state: State) {
  const [id, name, place, type] = active(state);
  const record = type === "database";
  const actions = spaces.map(([resource, label]) => ({ id: `use.${resource}`, label }));
  actions.push(
    { id: record ? "get" : "preview", label: record ? "读取内容" : "查看文件" },
    { id: record ? "put" : "pick", label: record ? "保存内容" : "选择文件" },
  );
  if (state.revisions?.[id]) {
    if (place === "cloud") actions.push({ id: "share", label: "同步到其他可信设备" });
    actions.push({ id: "remove", label: "删除当前内容" });
  }
  return {
    title: "旅途行囊",
    text: `${name}\n${state.note ?? "编辑前先读取已存内容。"}`,
    ...(record ? { input: { label: "旅途见闻", limit: 2048, revision: state.writes ?? 0 } } : {}),
    actions,
  };
}
