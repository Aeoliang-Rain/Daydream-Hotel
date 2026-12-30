import type { Listing } from "../../../platform/sdk/src/client";
import { type Fields, checkFields } from "../../../platform/sdk/src/program";
import { type Task, sensitiveField, tasks } from "./AssistProtocol";
export type View = Task["kind"];
export type Command = {
  localState?: string;
  name: string;
  version: number;
  input: Fields;
  output: Fields;
  sideEffect: "write" | "device" | "none";
  risk: string;
};
export type ObjectGrant = {
  cloud?: true;
  resource: string;
  object: string;
  mode: "get" | "preview" | "search" | "changed";
  query?: string;
  revision?: string;
};
export type Scope = {
  object?: ObjectGrant;
  dream: string;
  digest: string;
  paused: boolean;
  once: boolean;
  persistent?: boolean;
  perMinute: number;
  remaining: number;
  views: View[];
  actions: string[];
  active: string | null;
};
export type Tool = {
  selectedAtLogin?: boolean;
  pendingRead?: string;
  id: string;
  caller: string;
  expiresIn: number;
  approval?: Scope;
};
export type History = { at: number; grant: string; operation: string; state: string };
export type ListingState = {
  persistent?: boolean;
  storageError?: boolean;
  tools: Tool[];
  history: History[];
};
export type Inspector = {
  microphone?: string | null;
  resources?: { location?: string; id: string; label: string; classification: string }[] | null;
  epoch: number;
  actions: Command[];
};
export type Selection = {
  object?: ObjectGrant;
  target: Listing;
  info: Inspector;
  duration: "once" | "timed" | "session" | "persistent";
  minutes: number;
  rate: number;
  views: View[];
  args: Map<string, string>;
};
export function targetFields(d: Listing) {
  return { dream: d.id, digest: d.digest, version: d.version };
}
export const scopeLinks = {
  requestMicrophone: "仅检查前台麦克风并提醒本人操作。工具无法开启录音或取得音频。",
  open: "按现有权限打开或聚焦。指定页面和参数需逐次确认。",
  read: "读取公开文字与控件标签。不会返回输入内容。",
  control: "点击公开按钮或请求填入草稿。填入前由你逐次确认。",
  visual: "给本机工具生成仅含公开界面的图片。请只授权可信工具。",
  point: "按已生成图片定位并操作公开按钮。",
};
export const viewLabel = (kind: View) => tasks[kind];
const secret = sensitiveField;
export function supportedAction(a: Command) {
  return (
    a.risk === "low" &&
    ["none", "device", "write"].includes(a.sideEffect) &&
    Object.keys(a.input).length <= 16 &&
    !Object.keys(a.input).some((k) => secret.test(k)) &&
    !Object.keys(a.output).some((k) => secret.test(k))
  );
}
function parseArgs(a: Command, raw: string) {
  let obj: unknown;
  try {
    obj = JSON.parse(raw);
  } catch {
    throw Error("ARGS");
  }
  if (
    !supportedAction(a) ||
    !checkFields(a.input, obj) ||
    new TextEncoder().encode(raw).length > 4096 ||
    /dhr1_|bearer\s|[A-Za-z0-9_-]{40,}/i.test(JSON.stringify(obj))
  )
    throw Error("ARGS");
  return { name: a.name, version: a.version, input: obj };
}
export function authorization(s: Selection) {
  const { target, info, views, rate, duration, minutes, args } = s;
  if (!Number.isSafeInteger(info.epoch) || !Number.isInteger(rate) || rate < 1 || rate > 60)
    throw Error("RATE");
  if (duration === "timed" && (!Number.isInteger(minutes) || minutes < 1 || minutes > 1440))
    throw Error("MINUTES");
  if (
    views.includes("requestMicrophone") &&
    (!info.microphone || s.object || args.size || views.length !== 1 || duration !== "once")
  )
    throw Error("MICROPHONE");
  if (s.object) {
    const o = s.object;
    const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
    if (args.size || views.length || duration === "persistent") throw Error("SEPARATE_OBJECT");
    if (
      !info.resources?.some((r) => r.id === o.resource && (r.location === "cloud") === !!o.cloud) ||
      (o.cloud
        ? !o.object ||
          o.object.startsWith("@") ||
          new TextEncoder().encode(o.object).length > 96 ||
          /\p{C}/u.test(o.object)
        : !uuid.test(o.object) || /^[-0]+$/.test(o.object)) ||
      (o.mode === "changed" && !(o.cloud ? /^[0-9a-f]{64}$/ : uuid).test(o.revision ?? "")) ||
      (o.mode === "search" &&
        (!o.query?.trim() ||
          new TextEncoder().encode(o.query).length > 128 ||
          /\p{C}/u.test(o.query)))
    )
      throw Error("OBJECT");
  } else if (!views.length && !args.size) throw Error("EMPTY");
  if (views.includes("control") && !views.includes("read")) throw Error("READ");
  if (views.includes("point") && !views.includes("visual")) throw Error("VISUAL");
  if (duration === "once" && (views.includes("control") || views.includes("point")))
    throw Error("ONCE");
  if (args.size > 16) throw Error("MANY");
  const actions = info.actions
    .filter((a) => args.has(a.name))
    .map((a) => {
      if (a.sideEffect === "write" && duration !== "once") throw Error("WRITE");
      return parseArgs(a, args.get(a.name) ?? "");
    });
  if (actions.length !== args.size) throw Error("ARGS");
  return {
    ...targetFields(target),
    ...(s.object ? { object: s.object } : {}),
    epoch: info.epoch,
    actions,
    views,
    perMinute: rate,
    duration,
    ...(duration === "timed" ? { seconds: minutes * 60 } : {}),
  };
}
export const feedback: Record<string, string> = {
  PERSONAL_CONFIRMATION_CANCELLED: "已取消或超时，授权范围未变。",
  MICROPHONE: "前台录音申请须单独授权一次，请取消其他范围。",
  ARGS: "请核对参数的字段、类型与长度。不要输入凭据或秘密信息。",
  RATE: "请设置每分钟 1 至 60 次。",
  MINUTES: "请输入 1 至 1440 分钟。",
  SEPARATE_OBJECT: "读取对象需单独配对，请取消其他动作、画面权限和长期授权。",
  OBJECT: "请核对来源、对象编号或记录键和查找条件。查找文字最多 128 字节。",
  EMPTY: "请至少选择一项授权。",
  READ: "操作控件需另选读取公开控件。请核对两项权限。",
  VISUAL: "按画面定位需另选获取公开画面。请核对两项权限。",
  ONCE: "读后操作至少需要两次请求，请明确选择期限或取消操作权限。",
  WRITE: "修改数据的动作需要单次授权，请核对具体参数。",
  MANY: "每次最多选择 16 个声明动作。",
  DENIED: "授权失败。请检查梦境访问权限和酒店策略。",
  AUTOMATION_DENIED: "酒店暂不允许该操作。请核对梦境权限、版本和实例策略。",
  AUTOMATION_LIMIT: "已达到当前请求上限，请稍后重试。",
  AUTOMATION_EXPIRED: "配对请求已失效。请重新发起配对并核对编号。",
  STALE: "请求状态或版本已更改。请刷新后重新核对。",
  STALE_CONTEXT: "账号或版本已更改。请重新打开此页。",
  OFFLINE: "请恢复与酒店的连接。",
  APPROVAL_REQUIRED: "酒店要求先申请使用这项能力。",
};
