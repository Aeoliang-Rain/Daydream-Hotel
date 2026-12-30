type State = { lines: string[]; balance?: number; message?: string };
type Reply =
  | { name: "visit.checkIn"; value: { balance: number; awarded: boolean } }
  | { name: "notes.list"; value: { lines: string[] } };

export function connect() {
  return { call: { name: "notes.list", input: {}, version: 1 } };
}

export function interact(id: string, state: State) {
  if (id === "claim") return { call: { name: "visit.checkIn", input: {}, version: 1 } };
  if (id === "refresh") return connect();
  return { state };
}

export function receive(reply: Reply, state: State) {
  if (reply.name === "notes.list") return { state: { ...state, lines: reply.value.lines } };
  return {
    state: {
      ...state,
      balance: reply.value.balance,
      message: reply.value.awarded ? "打卡成功" : "今天已打卡",
    },
  };
}

export function view(state: State) {
  return {
    title: "旅途速览",
    text: [
      state.message ? `${state.message} · 共 ${state.balance} 积分` : "今天的旅程，从打卡开始。",
      state.lines?.length
        ? `最近一条记录\n${state.lines[state.lines.length - 1]}`
        : "还没有本机记录。",
    ].join("\n\n"),
    actions: [
      { id: "claim", label: "今日打卡" },
      { id: "refresh", label: "刷新本机记录" },
    ],
  };
}
