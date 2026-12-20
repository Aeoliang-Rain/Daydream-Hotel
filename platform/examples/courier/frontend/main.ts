// A standalone protocol-5 program. No cloud code or general network access.
type State = {
  send?: string;
  read?: string;
  mlsGroup?: string;
  mlsEpoch?: number;
  note?: string;
  revision?: number;
  last?: string;
  media?: string;
};
type Item = { id: string; state: string; attachment?: boolean };
type Answer = {
  ref?: string;
  access?: string;
  error?: string;
  member?: string;
  text?: string;
  id?: string;
  completed?: boolean;
  groupId?: string;
  epoch?: number;
  available?: number;
  joined?: { groupId: string; epoch: number }[];
  ciphertextB64?: string;
};
export function connect() {
  return { state: {} };
}
export function interact(id: string, state: State, _env: unknown, input = "") {
  const dispatch = (name: string, args: Record<string, unknown> = {}) => ({
    call: { name: `secure.${name}`, version: 1, input: args },
  });
  if (id === "mls-keys") return dispatch("mls.ensureKeyPackages", { force: true });
  if (id === "mls-create")
    return dispatch("mls.createGroup", { groupId: input.trim() });
  if (id === "mls-sync") return dispatch("mls.syncWelcomes");
  if (id === "mls-add" && state.mlsGroup)
    return dispatch("mls.addMember", { groupId: state.mlsGroup, targetDevice: input.trim() });
  if (id === "mls-send" && state.mlsGroup)
    return dispatch("mls.encrypt", { groupId: state.mlsGroup, text: input });
  if (id === "member") return dispatch("members.self");
  if (id === "verify") return dispatch("devices.requestVerification");
  if (id === "read" || id === "send")
    return dispatch("sessions.open", {
      access: id,
      purpose: id === "read" ? "阅读来信及图片" : "投递来信及管理会话成员",
    });
  if (id === "invite" || id === "remove")
    return dispatch(`members.${id}`, { ref: state.send, member: input.trim() });
  if (id === "post") return dispatch("messages.send", { ref: state.send, text: input });
  if (id === "sync") return dispatch("messages.list", { ref: state.read });
  if (id === "text") return dispatch("messages.read", { ref: state.read, id: state.last });
  if (id === "photo") return dispatch("attachments.prepare", { ref: state.send });
  if (id === "preview") return dispatch("attachments.open", { ref: state.read, id: state.media });
  return { state };
}
export function receive(reply: { name: string; value: Answer | Item[] }, prev: State) {
  const state = { ...prev };
  const x = reply.value;
  if (Array.isArray(x)) {
    const visible = x.filter((item) => item.state === "SEALED");
    state.last = visible.filter((item) => !item.attachment).pop()?.id;
    state.media = visible.filter((item) => item.attachment).pop()?.id;
    state.note = visible.length
      ? `本页可读取 ${visible.length} 条来信。`
      : "本页暂无可读取的来信。";
  } else if (x?.error) {
    state.note = `未完成 · ${x.error}`;
  } else if (x?.groupId && typeof x.epoch === "number") {
    state.mlsGroup = x.groupId;
    state.mlsEpoch = x.epoch;
    state.note = `MLS 群组就绪 · 纪元 ${x.epoch}`;
  } else if (typeof x?.available === "number") {
    state.note = `MLS 密钥包已补充 · 可用 ${x.available}`;
  } else if (Array.isArray(x?.joined)) {
    const first = x.joined[0];
    if (first) {
      state.mlsGroup = first.groupId;
      state.mlsEpoch = first.epoch;
    }
    state.note = `已同步 ${x.joined.length} 个 MLS 欢迎包。`;
  } else if (x?.ciphertextB64) {
    state.note = "MLS 密文已加密生成。";
    state.revision = (state.revision ?? 0) + 1;
  } else if (x?.ref && (x.access === "read" || x.access === "send")) {
    state[x.access] = x.ref;
    state.note =
      x.access === "read" ? "已允许读取。选择同步来信。" : "已允许投递。输入正文或成员编号。";
  } else if (x?.member) state.note = `我的梦境成员编号\n${x.member}`;
  else if (x?.text) state.note = x.text;
  else {
    state.note = x?.id ? "已投递。" : x?.completed ? "操作完成。" : "已取消。";
    if (x?.id) state.revision = (state.revision ?? 0) + 1;
  }
  return { state };
}
export function view(state: State) {
  const actions = [
    { id: "verify", label: "核验设备" },
    { id: "mls-keys", label: "补充 MLS 密钥包" },
    { id: "mls-sync", label: "同步 MLS 群组" },
    { id: "mls-create", label: "创建 MLS 群组" },
    { id: "member", label: "我的成员编号" },
    { id: "send", label: "创建或选择投递会话" },
    { id: "read", label: "选择收信会话" },
  ];
  if (state.mlsGroup)
    actions.push(
      { id: "mls-add", label: "MLS 邀请设备" },
      { id: "mls-send", label: "MLS 加密发送" },
    );
  if (state.send)
    actions.push(
      { id: "invite", label: "邀请成员" },
      { id: "remove", label: "移出成员" },
      { id: "post", label: "发送来信" },
      { id: "photo", label: "选择附件" },
    );
  if (state.read) actions.push({ id: "sync", label: "同步来信" });
  if (state.last) actions.push({ id: "text", label: "阅读来信" });
  if (state.media) actions.push({ id: "preview", label: "查看图片" });
  return {
    title: "云上信使",
    text: state.note ?? "先核验设备，再选择会话。酒店负责投递密文。",
    input: { label: "信件正文或梦境成员编号", limit: 2048, revision: state.revision ?? 0 },
    actions,
  };
}
