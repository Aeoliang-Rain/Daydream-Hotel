type State = { lines: string[]; notice: string; revision: number };

export function connect() {
  return { call: { name: "notes.list", version: 1, input: {} } };
}

export function interact(id: string, state: State, _environment: unknown, text: string) {
  if (id === "save") return { call: { name: "notes.append", version: 1, input: { text } } };
  return { state };
}

export function receive(reply: { value: State; revision: number }) {
  return { state: { ...reply.value, revision: reply.revision } };
}

export function view({ lines, notice, revision }: State) {
  return {
    title: "本地列表",
    text: [notice, ...lines].filter(Boolean).join("\n") || "添加第一项。",
    input: { label: "新内容", limit: 160, revision },
    actions: [{ id: "save", label: "添加" }],
  };
}
