type State = { item?: string; detail?: string; versions?: Record<string, string> };
type Reply = { revision?: string; value?: string; error?: string };
const labels = { journal: "旅行日记", cycle: "睡眠记录", letters: "旅行信件", cards: "会员卡片" };
export function interact(id: string, state: State, _env: unknown, text: string) {
  const [kind, item] = id.split(".");
  if (!Object.hasOwn(labels, item)) return {};
  if (kind === "put" && !text.trim()) return { state: { ...state, detail: "请先写入一行内容。" } };
  if (kind !== "put" && kind !== "get") return {};
  return {
    state: { ...state, item },
    call: kind === "get"
      ? { name: "open." + item, version: 1, input: {} }
      : { name: "store." + item, version: 1, input: { parent: state.versions?.[item] ?? null, text } },
  };
}
export function receive({ value }: { value: Reply }, state: State) {
  const item = state.item;
  if (!item) return {};
  if (value.error) {
    const detail =
      value.error === "LOCAL_PRIVACY_CANCELLED"
        ? "已取消读取。"
        : value.error === "NOT_FOUND"
          ? "尚无记录。"
          : value.error === "LOCAL_WRITE_CONFLICT"
            ? "内容已更改，请先读取再保存。"
            : "暂时无法完成。";
    return { state: { ...state, detail } };
  }
  return {
    state: {
      ...state,
      detail: value.value ?? "已存入本机。",
      versions: { ...state.versions, [item]: value.revision },
    },
  };
}
export function view(state: State) {
  return {
    title: "随行匣",
    text: state.detail ?? "每个抽屉各存一份本地内容。",
    input: { label: "内容", limit: 240, revision: 0 },
    actions: Object.entries(labels).flatMap(([id, label]) => [
      { id: `get.${id}`, label: `读取${label}` },
      { id: `put.${id}`, label: `存入${label}` },
    ]),
  };
}
