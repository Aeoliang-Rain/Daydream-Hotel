type State = {
  resource?: string;
  note?: string;
  revisions?: Record<string, string>;
  writes?: number;
};
const object = "b9ac75d3-8bb8-4637-b814-84b62f53aa01";
const spaces = [
  ["draft", "本机草稿", "local", "database", true],
  ["notes", "同步手记", "cloud", "database", true],
  ["privateNotes", "私人记录", "cloud", "database", true],
  ["localDraw", "本机图纸", "local", "folder", true],
  ["media", "同步图纸", "cloud", "folder", true],
  ["privatePhotos", "私人照片", "cloud", "folder", true],
  ["privatePlain", "私人素材记录（自动加密同步）", "cloud", "database", false],
  ["privatePlainFolder", "私人图纸同步（自动加密同步）", "cloud", "folder", false],
] as const;
function active(state: State) {
  return spaces.find(([name]) => name === state.resource) ?? spaces[0];
}
export function connect() {
  return { state: {} };
}
export function interact(id: string, state: State, _env: unknown, text = "") {
  if (id.startsWith("use.")) return { state: { ...state, resource: id.slice(4), note: undefined } };
  const [resource, , , kind, encrypted] = active(state);
  if (!encrypted) {
    if (id === "syncPull") {
      return {
        state: { ...state, resource },
        call: {
          name: "records.request",
          version: 1,
          input: { resource, operation: { kind: "syncPull" } },
        },
      };
    }
    if (id === "syncRead" || id === "syncReadCachedOnly") {
      return {
        state: { ...state, resource },
        call: {
          name: "records.request",
          version: 1,
          input: {
            resource,
            operation: {
              kind: "syncCachedRead",
              authorize: id === "syncRead",
            },
          },
        },
      };
    }
    if (kind === "database" && id === "put") {
      return {
        state: { ...state, resource },
        call: {
          name: "records.request",
          version: 1,
          input: {
            resource,
            operation: {
              kind: "commit",
              actions: [{ kind: "kvSet", key: object, value: { text }, overwrite: true }],
            },
          },
        },
      };
    }
  }
  const revision = state.revisions?.[resource];
  const operation =
    id === "put"
      ? { kind: id, object, value: { text }, parent: revision ?? null }
      : { kind: id, object, revision: id === "get" || id === "preview" ? undefined : revision };
  return {
    state: { ...state, resource },
    call: { name: "records.request", version: 1, input: { resource, operation } },
  };
}
export function receive(
  reply: {
    value: {
      revision?: string;
      value?: { text?: string };
      shared?: number;
      removed?: boolean;
      error?: string;
      keyVersion?: number;
      itemCount?: number;
      items?: { itemId: string; revision: number; value: unknown }[];
    };
  },
  state: State,
) {
  const { error, revision, removed, value, shared, keyVersion, itemCount, items } = reply.value;
  const [resource] = active(state);
  const revisions = { ...state.revisions };
  if (revision) revisions[resource] = revision;
  if (removed || error === "NOT_FOUND") delete revisions[resource];
  const note =
    error === "NOT_FOUND"
      ? "暂无内容，可以保存第一份。"
      : error === "MISSING_KEY"
        ? "当前设备缺少密钥。可从原设备为该版本补发。"
        : error
          ? `未完成 · ${error}`
          : removed
            ? "已删除。"
            : shared !== undefined
              ? `已同步至 ${shared} 台可信设备。`
              : Array.isArray(items)
                ? `已从加密缓存读回 ${items.length} 条（密钥版本 v${keyVersion ?? 1}）。`
                : itemCount !== undefined
                  ? `已拉取加密同步密文 ${itemCount} 条（密钥版本 v${keyVersion ?? 1}，未解密）。`
                  : (value?.text ?? "已完成。");
  return { state: { ...state, revisions, note, writes: (state.writes ?? 0) + 1 } };
}
export function view(state: State) {
  const [id, name, place, type, encrypted] = active(state);
  const record = type === "database";
  const actions = spaces.map(([resource, label]) => ({ id: `use.${resource}`, label }));
  if (!encrypted) {
    if (record) actions.push({ id: "put", label: "写入云端隐私记录" });
    actions.push(
      { id: "syncPull", label: "拉取加密同步缓存" },
      { id: "syncRead", label: "授权读回同步缓存" },
      { id: "syncReadCachedOnly", label: "仅读本地加密缓存" },
    );
  } else {
    actions.push(
      { id: record ? "get" : "preview", label: record ? "读取内容" : "查看文件" },
      { id: record ? "put" : "pick", label: record ? "保存内容" : "选择文件" },
    );
    if (state.revisions?.[id]) {
      if (place === "cloud") actions.push({ id: "share", label: "同步到其他可信设备" });
      actions.push({ id: "remove", label: "删除当前内容" });
    }
  }
  return {
    title: "旅途行囊",
    text: `${name}\n${state.note ?? "编辑前先读取已存内容。"}`,
    ...(record ? { input: { label: "旅途见闻", limit: 2048, revision: state.writes ?? 0 } } : {}),
    actions,
  };
}
