export function view(state: { status?: string } = {}) {
  return {
    title: "剪贴板试用",
    text: state.status ?? "确认前不会读取剪贴板。只显示格式和大小，不展示内容。",
    actions: [
      { id: "text", label: "粘贴纯文本" },
      { id: "rich", label: "粘贴富文本" },
      { id: "image", label: "粘贴图片" },
      { id: "file", label: "粘贴文件" },
      { id: "write", label: "复制问候" },
    ],
  };
}
export function interact(id: string) {
  const write = id === "write";
  return {
    call: {
      name: write ? "clipboard.write" : "clipboard.read",
      version: 1,
      input: write ? { format: "text", text: "旅者，愿今晚有个好梦。" } : { format: id },
    },
  };
}
export function receive({ value }: { value: { bytes?: number; format?: string; error?: string } }) {
  return { state: { status: value.error ?? `${value.format} · ${value.bytes} 字节` } };
}
