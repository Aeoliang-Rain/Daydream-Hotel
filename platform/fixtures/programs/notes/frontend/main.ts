type State = { lines: string[]; notice: string; revision: number };

function request(name: string, input: object) {
  return { call: { name, input, version: 1 } };
}
export function connect() {
  return request("notes.list", {});
}
export function receive(result: { value: State; revision: number }) {
  return { state: { ...result.value, revision: result.revision } };
}
export function interact(id: string, state: State, _env: unknown, text: string) {
  if (id === "save") return request("notes.append", { text });
  if (/^remove-[0-9]+$/.test(id))
    return request("notes.remove", { index: Number(id.slice(7)), revision: state.revision });
  return { state };
}
export function view(state: State) {
  return {
    title: "窗边便笺",
    text: [
      state.notice || "便笺只保存在本机。",
      ...state.lines.map((line, i) => `${i + 1}. ${line}`),
    ].join("\n"),
    input: { label: "写一条便笺", limit: 160, revision: state.revision },
    actions: [
      { id: "save", label: "保存到本机" },
      ...state.lines.map((_, index) => ({
        id: `remove-${index}`,
        label: `删除第 ${index + 1} 条`,
      })),
    ],
  };
}
