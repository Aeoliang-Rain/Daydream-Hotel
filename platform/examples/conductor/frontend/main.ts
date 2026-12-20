// Discover only host-approved capabilities. Each step requires an explicit
// interaction. Never guess a target if several have been approved.
type Entry = { id: string; target: string; preferred: boolean; spec: { name: string } };
type State = { peers?: Entry[]; handle?: string; fileId?: string; note?: string };
const specs: Record<string, string> = {
  "music.status": "读取播放状态",
  "report.show": "打开月报",
  "report.inspect": "选择报表文件",
};
function selected(s: State, name: string) {
  const list = s.peers?.filter((p) => p.spec.name === name) ?? [];
  return list.find((p) => p.preferred) ?? (list.length === 1 ? list[0] : undefined);
}
export function view(s: State) {
  const actions = [{ id: "discover", label: "发现已授权操作" }];
  for (const [name, label] of Object.entries(specs))
    if (selected(s, name)) actions.push({ id: name, label });
  if (s.handle) actions.push({ id: "inspect", label: "读取文件大小" });
  return {
    title: "梦境助手",
    text: s.note ?? "请先在梦境委托中核对目标和操作，再查找可用的授权。",
    actions,
  };
}
export function interact(id: string, s: State) {
  if (id === "discover") return { call: { name: "dream.discover", version: 1, input: {} } };
  if (id === "inspect" && s.handle)
    return {
      call: {
        name: "dream.invoke",
        version: 1,
        input: { id: s.fileId, file: s.handle, input: {} },
      },
    };
  const p = selected(s, id);
  if (!p) return { state: { note: "请选定这个操作的默认梦境" } };
  if (id === "report.inspect")
    return {
      state: { ...s, fileId: p.id },
      call: { name: "dream.file", version: 1, input: { id: p.id } },
    };
  return {
    call: {
      name: "dream.invoke",
      version: 1,
      input: { id: p.id, input: id === "report.show" ? { topic: "十二月" } : {} },
    },
  };
}
export function receive(
  {
    name,
    value,
  }: {
    name: string;
    value: {
      choices?: Entry[];
      value?: { plays?: number; page?: string; bytes?: number };
      error?: string;
      handle?: string;
    };
  },
  s: State,
) {
  if (value.error) return { state: { note: `操作未获准 · ${value.error}` } };
  if (name === "dream.discover") {
    const peers = value.choices ?? [];
    const choose = peers.some((p) => !selected({ peers }, p.spec.name));
    return {
      state: {
        peers,
        note: `可用授权 ${peers.length}${choose ? " · 请为重复的操作指定默认梦境" : ""}`,
      },
    };
  }
  if (name === "dream.file")
    return { state: { ...s, handle: value.handle, note: "文件已选，请在 30 秒内读取" } };
  const data = value.value;
  const note = data?.page
    ? `已打开报表 · ${data.page}`
    : data?.bytes !== undefined
      ? `文件大小 ${data.bytes} 字节`
      : `播放次数 ${data?.plays}`;
  return { state: { peers: s.peers, note } };
}
