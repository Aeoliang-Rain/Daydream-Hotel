import { labels } from "./ShelfCompatibility";

// The immutable, server-rendered text and its digest remain authoritative.
// Unknown fields are called out for review, never treated as permission grants.
const words = new Map<string, string>([
  ["local", "本机"],
  ["cloud", "云端"],
  ["ordinary", "普通信息"],
  ["private", "隐私信息"],
  ["compute", "本机计算"],
  ["navigate", "页面导航"],
  ["media.control", "媒体控制"],
  ["microphone", "麦克风"],
  ["camera", "摄像头"],
  ["screen", "屏幕"],
  ["once", "单次"],
  ["foreground", "前台"],
  ["background", "后台"],
  ["coarse", "大致位置"],
  ["precise", "精确位置"],
  ["instant", "即时"],
  ["scheduled", "定时"],
  ["remote", "远程"],
  ["text", "文本"],
  ["rich", "富文本"],
  ["image", "图片"],
  ["file", "文件"],
  ["online", "仅联网"],
  ["offline", "离线"],
  ["s3", "对象存储"],
]);
function names(items: unknown): string {
  if (!Array.isArray(items) || !items.length) return "未声明";
  return items.map((item) => words.get(item) ?? `待核对（${String(item)}）`).join("、");
}

function summarize(line: string) {
  const hotel =
    /^酒店账号、业务存储与备份 · 文件存储 (\S+) · 代码托管 (true|false) · 自助注册 (true|false) · 提醒渠道 (.*)$/.exec(
      line,
    );
  if (hotel) {
    const storage =
      hotel[1] === "local"
        ? "酒店本地存储"
        : hotel[1] === "s3"
          ? "对象存储"
          : hotel[1] === "offline"
            ? "存储离线"
            : "存储方式待核对";
    return `酒店账号、业务存储与备份 · ${storage}\n代码托管${hotel[2] === "true" ? "已启用" : "未启用"} · 自助注册${hotel[3] === "true" ? "已启用" : "未启用"}\n提醒渠道 · ${hotel[4] || "未启用"}`;
  }
  const sep = line.indexOf("　");
  const kind = line.slice(0, sep);
  const value = line.slice(sep + 1);
  const unknown = `${sep > 0 ? kind : "数据流"} · 有未识别的内容，请展开技术详情核对。`;
  if (sep < 0) return unknown;
  if (kind === "SDK" || kind === "外部服务") return line;
  const [name, second, third, ...rest] = value.split(" · ");
  if (kind === "网络接收方" && second && third)
    return `网络接收方 · ${name} 经${words.get(second) ?? second}访问 ${third}`;
  if (kind === "操作" && second && third)
    return `操作 · ${name} 需要${words.get(second) ?? `项目权限「${second}」`}，由模块 ${third} 处理`;
  try {
    if (kind === "数据" && second && third) {
      const privacy = JSON.parse(rest.join(" · "));
      const scope = `数据项 ${name} · ${names([second, third])}`;
      if (!privacy) return `${scope} · 未声明额外用途`;
      return `${scope} · ${privacy.purpose} · ${privacy.contents.join("、")}`;
    }
    const data = JSON.parse(value);
    if (kind === "运行条件") {
      return [
        `运行条件 · ${labels(data.platforms)} · ${labels(data.devices)} · ${labels(data.windows)}`,
        `布局 · ${labels(data.orientation)}，最小 ${data.minWidth} × ${data.minHeight}，内存 ${data.memoryMiB} MiB，输入 ${labels(data.inputAny)}`,
        `必需能力 · ${names(data.required)}\n可选能力 · ${names(data.optional)}`,
        data.offline && `联网要求 · ${names([data.offline])}`,
        data.localState && `本机状态保存到 ${data.localState}`,
      ]
        .filter(Boolean)
        .join("\n");
    }
    if (!Array.isArray(data)) return unknown;
    if (!data.length) return `${kind} · 未声明`;
    return data
      .map((item) => {
        if (kind === "采集")
          return `采集 · ${names([item.device])}，${item.background ? "申请后台采集" : "未申请后台采集"} · ${item.purpose}`;
        if (kind === "定位")
          return `定位 · ${names(item.modes)} · ${names(item.precision)} · ${item.purpose}`;
        if (kind === "剪贴板")
          return `剪贴板 · 读取 ${names(item.read)} · 写入 ${names(item.write)}`;
        if (kind === "通知") return `通知 · ${item.label} · ${names(item.kinds)}`;
        return unknown;
      })
      .join("\n");
  } catch {
    return unknown;
  }
}

export function reviewFlows(flows: string) {
  return (
    flows.split("\n").filter(Boolean).map(summarize).join("\n") ||
    "未提供数据流信息，请核对技术详情。"
  );
}
