import { useEffect, useRef, useState } from "react";
import {
  type DataPermission,
  type DataTask,
  type StudioData,
  studioData,
} from "../../../platform/sdk/src/migration";
import { useDecision } from "./Decision";
import { rpc } from "./connection";

const reasons: Record<string, string> = {
  DATA_MIGRATION_REQUIRED:
    "目标版本与数据结构不兼容。请先用声明逆向迁移的签名版本预演，核对历史变更后再激活。",
  DATA_WRITES_BUSY: "仍有写入正在进行。请在预演有效期内重试，过期后重新预演。",
  DATA_PACKAGE_TOO_LARGE: "数据包超出限制，请在来源端拆分。",
  QUEUE_LIMIT: "项目中等待处理的批次过多。请先完成或取消未生效的任务。",
  DATA_CONTENT_DAMAGED: "酒店未能核验当前内容。操作已停止，请联系管理员。",
  MEMBER_ATTACHMENT: "成员记录不可携带附件，请在来源端移除。",
  ALREADY_CURRENT: "签名版本已在使用，请取消联动发布后重试。",
  DENIED: "权限不足或委派已失效。请刷新项目清单。",
  DATA_MAINTENANCE_DISABLED: "酒店暂未启用数据维护。",
  REAUTH_REQUIRED: "请重新认证并在两分钟内重试。重新打开项目后，可在任务中再次预演。",
  DATA_BASELINE_CHANGED: "项目、权限或数据已变化。请刷新并重新预演。",
  BATCH_CONFLICT: "原批次与本次输入不一致。请选回原文件，或新建批次。",
  INVALID_DATA_PACKAGE: "包格式、文件或密钥不匹配。请检查结构版本和输入内容。",
  INVALID_MIGRATION: "迁移规则与目标结构、现有数据或签名版本不兼容。",
  DATA_TASK_EXPIRED: "任务已到期。请新建批次。",
  REVIEW_REQUIRED: "原预演已过期或任务已变化。请刷新后重新预演。",
  INVALID_MAPPING:
    "请检查稳定编号、字段映射和重复列。目标字段名应唯一且只含英文字母、数字和下划线。",
  RESTRICTED_FIELD: "发现不可导入的字段。请在来源端排除凭据、角色和权限等信息。",
  CORRUPT_ATTACHMENT: "附件长度、摘要或引用不一致。",
  CORRUPT_DOWNLOAD: "下载校验失败，未保存文件。请刷新后重试。",
  REQUEST_FAILED: "酒店请求失败。请刷新任务列表后核对处理结果。",
  ACCOUNT_CHANGED: "当前账号已变更，请重新进入造梦空间。",
};
export function message(e: unknown) {
  const code = e instanceof Error ? e.message : "";
  return Object.hasOwn(reasons, code)
    ? reasons[code]!
    : "未能完成操作。请检查输入与酒店连接，先刷新并核对结果。";
}
export const grants: Record<DataPermission, string> = {
  read: "查看概览",
  import: "导入内容",
  export: "导出内容",
  migrate: "迁移结构",
  publish: "随迁移发布签名版本",
  policy: "管理梦境策略",
  quota: "管理成员额度",
};
export const labels = (permissions: DataPermission[]) =>
  permissions.map((k) => grants[k]).join("、");
export const when = (v: string) => new Date(v).toLocaleString("zh-CN", { hour12: false });
export const amount = (n: number) => `${n.toLocaleString("zh-CN")} 字节`;
type Work = {
  api: ReturnType<typeof studioData>;
  signal: AbortSignal;
  tick: (task: DataTask, n: number) => void;
};
type Operation = (job: Work) => Promise<unknown>;
export type Maintenance = {
  data: StudioData;
  busy: boolean;
  run: (action: Operation, refresh?: boolean) => Promise<void>;
  confirm: (note: string) => Promise<boolean>;
  published: () => void;
  can: (p: DataPermission) => boolean;
};
export function useMaintenance(hotel: string, dream: string, published: () => void) {
  const [data, show] = useState<StudioData>();
  const [busy, wait] = useState(true);
  const [info, say] = useState("");
  const [error, warn] = useState("");
  const { ask, dialog } = useDecision();
  const current = useRef<AbortController | undefined>(undefined);
  const lock = useRef(false);
  const interrupt = useRef(false);
  const [progress, track] = useState<{ done: number; total: number }>();
  const stop = () => {
    interrupt.current = true;
  };
  useEffect(() => {
    const session = new AbortController();
    current.current = session;
    lock.current = true;
    wait(true);
    show(undefined);
    studioData((cmd, p) => rpc(cmd, p, session.signal), dream)
      .status()
      .then((v) => {
        if (!session.signal.aborted && v.dream === dream) show(v);
      })
      .catch((e) => {
        if (!session.signal.aborted) warn(message(e));
      })
      .finally(() => {
        if (!session.signal.aborted) {
          lock.current = false;
          wait(false);
        }
      });
    return () => {
      session.abort();
      current.current = undefined;
    };
  }, [dream]);
  async function run(action: Operation, refresh = true) {
    const signal = current.current?.signal;
    if (lock.current || !signal || signal.aborted) return;
    const api = studioData((cmd, p) => {
      signal.throwIfAborted();
      return rpc(cmd, p, signal);
    }, dream);
    lock.current = true;
    interrupt.current = false;
    wait(true);
    say("");
    warn("");
    let pausing: DataTask | undefined;
    try {
      const note = await action({
        api,
        signal,
        tick: (task, done) => {
          signal.throwIfAborted();
          if (interrupt.current && done < task.total) {
            pausing = task;
            throw Error("PAUSE_REQUESTED");
          }
          track({ done, total: task.total });
        },
      });
      if (!signal.aborted && typeof note === "string") say(note);
    } catch (e) {
      if (signal.aborted) return;
      if (pausing) {
        try {
          await api.control("pause", pausing.id);
          say("任务已暂停。恢复上传需重新选择原文件，下载需重新校验全包。");
        } catch (err) {
          warn(message(err));
        }
      } else warn(message(e));
    } finally {
      if (!signal.aborted) {
        track(undefined);
        if (refresh) {
          try {
            const v = await api.status();
            if (!signal.aborted) show(v.dream === dream ? v : undefined);
          } catch (e) {
            if (!signal.aborted) {
              show(undefined);
              warn(message(e));
            }
          }
        }
        if (!signal.aborted) {
          lock.current = false;
          wait(false);
        }
      }
    }
  }
  function reload() {
    return run(async () => {});
  }
  const ctx: Maintenance | undefined = data
    ? {
        data,
        busy,
        run,
        published,
        confirm: (note) => ask(`酒店 ${hotel} · 正式环境 · ${data.title}（${dream}）。${note}`),
        can: (p) => data.enabled && data.permissions.includes(p),
      }
    : undefined;
  return { ctx, busy, reload, info, error, progress, stop, dialog };
}
