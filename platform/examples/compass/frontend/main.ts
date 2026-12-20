import { compute } from "@daydream/sdk/guest";
const checks = {
  capacity: "查看性能额度",
  weather: "查看天气服务状态",
  trust: "查看信任设备状态",
  location: "查看定位可用性",
};
type State = { id?: string; steps?: number; message: string };
export function connect() {
  return { state: { message: "在本机模块中检查服务可用性。" } };
}
export function interact(id: string, s: State) {
  if (id === "eligibility" && !s.id)
    return { call: compute.access("compass", "check.weather", "net.status", "weather") };
  if (id === "start" && !s.id) return { call: compute.load("session", "compass") };
  if (s.id && id === "stop") return { call: compute.release(s.id) };
  if (s.id && Object.hasOwn(checks, id))
    return {
      call: compute.step(s.id, s.steps ?? 0, { name: `check.${id}`, version: 1, input: {} }),
    };
  return {};
}
export function receive(
  {
    name,
    value,
  }: {
    name: string;
    value: {
      state?: string;
      error?: string;
      task?: State;
      result?: { value: { message: string } };
    } & State;
  },
  s: State,
) {
  if (value.error) return { state: { message: value.error } };
  if (name === "compute.access") {
    const message =
      value.state === "CONSENT_REQUIRED"
        ? "查询天气服务状态时还需确认。"
        : value.state === "POLICY_DISABLED"
          ? "当前酒店策略限制了操作。"
          : value.state === "UNSUPPORTED_HOST"
            ? "请使用已安装的客户端。"
            : value.state === "UNDECLARED"
              ? "天气服务缺少声明。"
              : "暂时无法判断。";
    return { state: { message } };
  }
  if (name === "compute.load")
    return { state: { id: value.id, steps: value.steps, message: "选择要核对的项目。" } };
  if (name === "compute.release") return connect();
  if (name === "compute.step")
    return {
      state: {
        ...s,
        steps: value.task?.steps,
        message: value.result?.value.message ?? "服务暂不可用",
      },
    };
  return {};
}
export function view(s: State) {
  return {
    title: "旅途罗盘",
    text: s.message,
    actions: s.id
      ? [
          ...Object.entries(checks).map(([id, label]) => ({ id, label })),
          { id: "stop", label: "结束检查" },
        ]
      : [
          { id: "start", label: "准备本机模块" },
          { id: "eligibility", label: "检查天气服务权限" },
        ],
  };
}
