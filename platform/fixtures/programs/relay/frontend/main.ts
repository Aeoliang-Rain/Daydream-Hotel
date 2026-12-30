type Stamp = { amount: number; balance: number; day: string; awarded: boolean };
type Notes = { lines: string[]; notice: string };
type State = Notes & { revision: number; stamp?: Stamp };
type Reply =
  | { name: "visit.checkIn"; value: Stamp }
  | { name: "notes.list" | "notes.append" | "notes.remove"; value: Notes; revision: number };

function request(name: string, input: object) {
  return { call: { name, input, version: 1 } };
}

export function connect() {
  return request("notes.list", {});
}

export function receive(reply: Reply, state: State) {
  if (reply.name === "visit.checkIn") return { state: { ...state, stamp: reply.value } };
  return { state: { ...state, ...reply.value, revision: reply.revision } };
}

export function interact(id: string, state: State, _environment: unknown, text: string) {
  if (id === "claim") return request("visit.checkIn", {});
  if (id === "save") return request("notes.append", { text });
  if (/^remove-[0-9]+$/.test(id))
    return request("notes.remove", { index: Number(id.slice(7)), revision: state.revision });
  return { state };
}

export function view(state: State) {
  const { lines, notice, revision, stamp } = state;
  return {
    title: "旅途打卡簿",
    text: [
      stamp
        ? `${stamp.day} · ${stamp.awarded ? `收到 ${stamp.amount} 积分` : "今天已打卡"}，共 ${stamp.balance} 积分。`
        : "每天可在酒店打卡一次，同一账号的积分在各设备共享。",
      "旅途记录只保存在本机，打卡时不会上传记录。",
      notice,
      ...lines.map((line, index) => `${index + 1}. ${line}`),
    ].filter(Boolean).join("\n"),
    input: { label: "记下旅途一刻", limit: 160, revision },
    actions: [
      { id: "save", label: "保存到本机" },
      { id: "claim", label: "今日打卡" },
      ...lines.map((_, index) => ({
        id: `remove-${index}`,
        label: `删除第 ${index + 1} 条`,
      })),
    ],
  };
}
