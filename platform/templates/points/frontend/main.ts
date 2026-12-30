type State = { balance?: number; awarded?: boolean };

export function connect() {
  return { state: {} };
}

export function interact(id: string, state: State) {
  if (id === "visit") return { call: { name: "visit.checkIn", version: 1, input: {} } };
  return { state };
}

export function receive(reply: { value: State }) {
  return { state: reply.value };
}

export function view({ balance, awarded }: State) {
  return {
    title: "每日签到",
    text: balance === undefined
      ? "每天签到一次。"
      : `${awarded ? "签到成功" : "今天已签到"}，共 ${balance} 分。`,
    actions: [{ id: "visit", label: "签到" }],
  };
}
