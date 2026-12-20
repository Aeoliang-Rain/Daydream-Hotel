import { Button } from "@fluentui/react-components";
import { useEffect, useState } from "react";
import {
  type CloudPreference,
  type CloudPrompt,
  cloudPreferences,
  startCloudSession,
} from "../../../platform/sdk/src/privacy";
import type { Program } from "../../../platform/sdk/src/program";
import type { RecordContext } from "../../../platform/sdk/src/records";
import { confirmAttachment } from "./AttachmentAccess";
import { encryptedAction } from "./StorageFiles";
import { VaultPolicyPanel } from "./VaultPolicyPanel";
import { native, rpc } from "./connection";

type Preference = CloudPreference & { label?: string; kind?: string };
function Preferences({ local }: { local: boolean }) {
  const [rows, list] = useState<Preference[]>();
  const [note, report] = useState("");
  const [working, wait] = useState(false);
  const service = cloudPreferences(rpc);
  async function refresh(object?: string) {
    wait(true);
    report("");
    try {
      if (object) {
        if (local) await rpc("forgetLocalPrivacy", { object });
        else await service.forget(object);
        list((current) => current?.filter((x) => x.object !== object));
        report(
          local
            ? "已清除。若本次登录或前端运行仍有授权，会在其结束后恢复提醒。"
            : "已清除并通知酒店轮换同步密钥。本地同步密钥将在退出或重新核验时丢弃，已有资料保留。",
        );
        return;
      }
      list(local ? await rpc<Preference[]>("localPrivacyPreferences") : await service.list());
    } catch {
      report(
        local
          ? "无法读取本机偏好，请核对当前账号的数据保留设置。"
          : "无法核对云端偏好，请检查连接和登录状态。",
      );
    } finally {
      wait(false);
    }
  }
  return (
    <section className="stack" aria-label={local ? "本机读取提醒" : "云端读取提醒"}>
      <h3>{local ? "本机读取提醒" : "云端读取提醒"}</h3>
      <div className="row">
        <Button onClick={() => void refresh()} disabled={working}>
          {local ? "查看本机偏好" : "查看云端偏好"}
        </Button>
      </div>
      {rows?.length === 0 && <p>没有记住的选择。</p>}
      {rows?.map((item) => (
        <div key={item.object} className="stack">
          <strong dir="auto">
            {item.title || item.dream} · {item.label || item.resource}
          </strong>
          <span>用途（造梦者声明）　{item.declaration.purpose}</span>
          <span>包含内容（造梦者声明）　{item.declaration.contents.join("、")}</span>
          <div className="row">
            <Button disabled={working} onClick={() => void refresh(item.object)}>
              清除“不再问”
            </Button>
          </div>
        </div>
      ))}
      <output>{note}</output>
    </section>
  );
}

export function PrivacyPanel() {
  return (
    <section className="stack" aria-label="隐私数据读取">
      <h2>隐私数据读取</h2>
      <p>按数据库或文件夹分别管理。清除偏好会恢复提醒，已保存的资料会保留。</p>
      {native && <VaultPolicyPanel product="traveler" />}
      {native && <Preferences local />}
      <Preferences local={false} />
    </section>
  );
}
export type PendingApproval = {
  url?: string;
  promptId?: string;
  expires?: number;
  cancel: () => void;
};
export function Pending({ value }: { value: PendingApproval }) {
  const [statusNote, setStatusNote] = useState("");
  const [checking, setChecking] = useState(false);
  const [remaining, setRemaining] = useState<number | undefined>(() =>
    value.expires ? Math.max(0, Math.ceil(value.expires - Date.now() / 1000)) : undefined,
  );
  useEffect(() => {
    if (!value.expires) {
      setRemaining(undefined);
      return;
    }
    const target = value.expires;
    const update = () => setRemaining(Math.max(0, Math.ceil(target - Date.now() / 1000)));
    update();
    const timer = window.setInterval(update, 1000);
    return () => window.clearInterval(timer);
  }, [value.expires]);
  async function copyLink() {
    if (!value.url) return;
    try {
      await navigator.clipboard.writeText(value.url);
      setStatusNote("已复制确认链接。");
    } catch {
      setStatusNote("无法自动复制，请长按或手动打开确认链接。");
    }
  }
  async function checkStatus() {
    if (!value.promptId || checking) return;
    setChecking(true);
    try {
      const r = await rpc<{ state: string }>("checkPrivacyPrompt", { prompt: value.promptId });
      setStatusNote(
        r.state === "approved"
          ? "已收到确认结果，正在继续读取…"
          : r.state === "cancelled"
            ? "本次操作已取消。"
            : r.state === "expired"
              ? "确认已过期，请重新发起。"
              : "尚未收到确认结果，请先在独立浏览器页完成确认。",
      );
    } catch {
      setStatusNote("暂无法核验确认状态，请稍后再试。");
    } finally {
      setChecking(false);
    }
  }
  return (
    <section aria-label="等待酒店授权" className="stack">
      <output>
        请在酒店独立授权页核对本次读取（单次 / 单运行 / 永久）。
        {remaining !== undefined &&
          (remaining > 0 ? ` 剩余 ${remaining} 秒。` : " 已超时，请取消或重新发起。")}
      </output>
      <div className="row">
        {value.url && (
          <>
            <a
              href={value.url}
              target="_blank"
              rel="noopener noreferrer"
              referrerPolicy="no-referrer"
            >
              重新打开确认链接
            </a>
            <Button onClick={() => void copyLink()}>复制确认链接</Button>
          </>
        )}
        {value.promptId && (
          <Button disabled={checking} onClick={() => void checkStatus()}>
            已在浏览器确认？点此核验状态
          </Button>
        )}
        <Button onClick={value.cancel}>取消本次读取</Button>
      </div>
      {statusNote && <output>{statusNote}</output>}
    </section>
  );
}

type Store = ReturnType<typeof import("./private-storage").storageBridge>;
function objectRequest(op: Record<string, unknown>) {
  const { kind, object, revision, value, parent } = op;
  const id = (s: unknown): s is string =>
    typeof s === "string" &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(s);
  if (!id(object)) throw Error("INVALID_OBJECT");
  if (
    kind === "get" &&
    (revision === undefined || id(revision)) &&
    (op.ownerMember === undefined || id(op.ownerMember))
  )
    return { kind, object, revision, ownerMember: op.ownerMember } as const;
  if (kind === "put" && value !== undefined && (parent == null || id(parent)))
    return { kind, object, parent: parent ?? null, value } as const;
  throw Error("INVALID_OBJECT");
}
export function resourceAccess(
  identity: RecordContext,
  program: Program,
  source: string,
  storage: Store,
  local: (
    resource: string,
    operation: unknown,
    userActivation?: boolean,
  ) => Promise<{ revision: string; value?: unknown }>,
  publish: (task?: PendingApproval) => void,
) {
  let closed = false;
  let abort = new AbortController();
  // Interactive sessions keep one "this run" decision across resources.
  // A restored native profile may instead receive a resource-bound run.
  type Cloud = Awaited<ReturnType<typeof startCloudSession>>;
  type Group = { api: Cloud; resource?: string };
  let cloud: Promise<Group> | undefined;
  const separate = new Map<string, Promise<Group>>();
  async function begin(resource: string): Promise<Group> {
    let scoped = false;
    const api = await startCloudSession(
      async <T,>(command: string, data?: unknown) => {
        if (!native || (command !== "startPrivacyRun" && command !== "endPrivacyRun"))
          return rpc<T>(command, data);
        const value = await rpc<T & { resourceBound?: boolean }>(command, {
          ...(data as object),
          resource,
        });
        if (command === "startPrivacyRun") scoped = value.resourceBound === true;
        return value;
      },
      identity,
      source,
      open,
      abort.signal,
    );
    return { api, resource: scoped ? resource : undefined };
  }
  async function forResource(resource: string) {
    cloud ??= begin(resource);
    const pending = cloud;
    const initial = await pending.catch((error) => {
      if (cloud === pending) cloud = undefined;
      throw error;
    });
    if (closed || abort.signal.aborted || cloud !== pending) throw Error("PRIVACY_CONTEXT_CHANGED");
    if (!initial.resource || initial.resource === resource) return initial.api;
    const group = separate.get(resource) ?? begin(resource);
    separate.set(resource, group);
    const result = await group.catch((error) => {
      if (separate.get(resource) === group) separate.delete(resource);
      throw error;
    });
    if (closed || abort.signal.aborted || separate.get(resource) !== group)
      throw Error("PRIVACY_CONTEXT_CHANGED");
    return result.api;
  }
  async function open(prompt: CloudPrompt) {
    if (closed || abort.signal.aborted) throw Error("PRIVACY_CONTEXT_CHANGED");
    if (!native) {
      const r = await fetch("./client/info", {
        redirect: "error",
        credentials: "same-origin",
        cache: "no-store",
        signal: abort.signal,
      });
      if (!r.ok) throw Error("PRIVACY_LOGIN_REQUIRED");
      const info = await r.json();
      const target = new URL(prompt.url);
      if (
        prompt.mode !== "external" ||
        prompt.transport !== "direct" ||
        target.protocol !== "https:" ||
        target.origin === location.origin ||
        info.approvalOrigin !== target.origin ||
        !/^[0-9a-f-]{36}$/.test(prompt.id) ||
        target.href !== `${target.origin}/_ddh/privacy/${prompt.id}`
      )
        throw Error("PRIVACY_LOGIN_REQUIRED");
    }
    if (closed || abort.signal.aborted) throw Error("PRIVACY_CONTEXT_CHANGED");
    publish({
      url: prompt.mode === "external" ? prompt.url : undefined,
      promptId: prompt.id,
      expires: prompt.expires,
      cancel: closeRequest,
    });
  }
  function closeRequest() {
    abort.abort();
    for (const group of [cloud, ...separate.values()])
      if (group) void group.then((x) => x.api.close()).catch(() => {});
    separate.clear();
    cloud = undefined;
    publish();
  }
  return {
    async read(input: Record<string, unknown>, gesture = false) {
      if (
        closed ||
        program.layers[source]?.role !== "frontend" ||
        typeof input.resource !== "string" ||
        !input.operation ||
        typeof input.operation !== "object" ||
        Array.isArray(input.operation)
      )
        throw Error("OPERATION_DENIED");
      const item = program.resources.find((r) => r.id === input.resource && r.access === "owner");
      if (!item) throw Error("OPERATION_DENIED");
      const operation = { ...(input.operation as Record<string, unknown>) };
      if (operation.kind === "cacheGet" || operation.kind === "cacheClear") {
        if (!native) throw Error("UNSUPPORTED_HOST");
        if (
          item.location !== "cloud" ||
          item.kind !== "database" ||
          item.classification !== "ordinary" ||
          item.encrypted ||
          !item.schema?.kv
        )
          throw Error("CACHE_DENIED");
      }
      const fileAction =
        item.encrypted &&
        ((item.kind === "folder" &&
          (item.location === "cloud" ||
            operation.kind === "pick" ||
            operation.kind === "preview")) ||
          operation.kind === "membership" ||
          operation.kind === "share" ||
          operation.kind === "remove");
      if (item.location === "local") {
        if (item.verification && !native) throw Error("VAULT_UNAVAILABLE");
        if (item.verification && !gesture) throw Error("VAULT_LOCKED");
        if (operation.ownerMember !== undefined) throw Error("INVALID_OBJECT");
        const invoke = (id: string, args: unknown) =>
          local(id, args, Boolean(item.verification && gesture));
        if (!native || program.requirements.localState === item.id) throw Error("OPERATION_DENIED");
        if (fileAction) return encryptedAction(storage, invoke, item, operation, gesture);
        const op = objectRequest(operation);
        if (!item.encrypted) return local(item.id, op);
        if (op.kind === "put") {
          const value = await storage.seal(item, op.object, op.value);
          if (closed) throw Error("SESSION_CLOSED");
          return invoke(item.id, { ...op, value });
        }
        const packet = await invoke(item.id, op);
        if (closed) throw Error("SESSION_CLOSED");
        const value = await storage.open(item, op.object, packet.value);
        if (closed) throw Error("SESSION_CLOSED");
        return { revision: packet.revision, value };
      }
      // QuickJS has no ambient crypto object. Preserve a supplied receipt
      // id for explicit reconciliation, even when it is malformed.
      if (item.schema && operation.kind === "commit" && !Object.hasOwn(operation, "request"))
        operation.request = crypto.randomUUID();
      if (
        operation.kind !== "readOwn" &&
        item.classification === "ordinary" &&
        item.kind === "database" &&
        item.schema
      )
        return rpc("records", {
          ...identity,
          sdk: 5,
          protocolVersion: 5,
          manifestVersion: 1,
          resource: item.id,
          operation,
        });
      if (abort.signal.aborted) abort = new AbortController();
      const current = abort;
      try {
        const session = await forResource(item.id);
        if (closed || current !== abort || current.signal.aborted)
          throw Error("PRIVACY_CONTEXT_CHANGED");
        if (item.encrypted) {
          if (fileAction)
            return await encryptedAction(storage, local, item, operation, gesture, session);
          const op = objectRequest(operation);
          const api = storage.cloud(session);
          return op.kind === "put"
            ? await api.put(item, op.object, op.value, op.parent)
            : await api.get(item, op.object, op.revision, op.ownerMember);
        }
        if (item.kind === "folder" && operation.command === "fileShare") {
          await confirmAttachment(
            gesture,
            item.label,
            operation,
            (id) => session.request(item.id, { command: "filePolicy", id }),
            storage.prompt,
            () => !closed && !abort.signal.aborted,
          );
        }
        return await session.request(item.id, operation);
      } catch (e) {
        if (
          current === abort &&
          e instanceof Error &&
          ["PRIVACY_CONTEXT_CHANGED", "PRIVACY_LOGIN_REQUIRED"].includes(e.message)
        )
          closeRequest();
        throw e;
      } finally {
        if (!closed && current === abort) publish();
      }
    },
    close() {
      closed = true;
      closeRequest();
    },
  };
}
