type Balance = { amount: number; balance: number; day: string; awarded: boolean };
export function connect() {
  return { state: {} };
}
export function interact(id: string, state: Balance) {
  if (id === "claim") return { call: { name: "visit.checkIn", version: 1, input: {} } };
  return { state };
}
export function receive(reply: { value: Balance }) {
  return { state: reply.value };
}
export function view(state: Partial<Balance>) {
  return {
    title: "晨光积分",
    text: state.day
      ? `${state.day} · ${state.awarded ? `今天收到 ${state.amount} 积分。` : "今天已领取。"}\n当前余额 ${state.balance} 积分。`
      : "每个酒店日可领取一次。多台设备共享同一份奖励。",
    actions: [{ id: "claim", label: "领取今日积分" }],
  };
}
