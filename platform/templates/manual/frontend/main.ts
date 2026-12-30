// A UI-only counter. Closing the view discards the count.
type State = { count?: number };

export function view(state: State) {
  return {
    title: "我的梦境",
    text: `已经点击 ${state.count ?? 0} 次。`,
    actions: [{ id: "count", label: "增加一次" }],
  };
}

export function interact(id: string, state: State) {
  return { state: id === "count" ? { count: (state.count ?? 0) + 1 } : state };
}
