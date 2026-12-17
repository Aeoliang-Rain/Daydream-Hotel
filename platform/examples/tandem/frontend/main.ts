type Route = { id: string; revision: string; values: { steps: number } };
type State = { row?: Route; empty?: boolean; notice?: string };
const table = "routes";

export function connect() {
  return { state: {} };
}
export function interact(id: string, state: State) {
  const records = (operation: unknown) => ({
    call: { name: "records.request", version: 1, input: { resource: "itinerary", operation } },
  });
  if (id === "load") return records({ kind: "list", selection: { table } });
  const row = state.row;
  if (id === "advance" && row)
    return {
      call: { name: "journey.advance", version: 1, input: { id: row.id, revision: row.revision } },
    };
  if (id === "new" && state.empty)
    return records({
      kind: "commit",
      actions: [{ kind: "create", table, values: { title: "云端同行", steps: 0 } }],
    });
  return { state };
}
export function receive(reply: { value: { rows?: Route[]; error?: string } }) {
  const { rows, error } = reply.value;
  if (error) return { state: { notice: `读取或写入未完成 · ${error}。请重新核对酒店记录。` } };
  if (!rows) return { state: { notice: "行程已更新。请重新读取最新进度。" } };
  const row = rows[0];
  if (!row) return { state: { empty: true, notice: "这次旅程还没有留下足迹。" } };
  return {
    state: { row: { id: row.id, revision: row.revision, values: { steps: row.values.steps } } },
  };
}
export function view(state: State) {
  const actions = [{ id: "load", label: "读取行程" }];
  if (state.empty) actions.push({ id: "new", label: "新建行程" });
  if (state.row) actions.push({ id: "advance", label: "合并这一步" });
  return {
    title: "云端同行",
    text: state.row
      ? `上次读到 ${state.row.values.steps} 步。合并时，两台设备各走的一步都会计入最新行程。`
      : (state.notice ?? "在两台设备上读取同一行程，再分别走一步。"),
    actions,
  };
}
