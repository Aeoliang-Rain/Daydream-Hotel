import { Button } from "@fluentui/react-components";
import { useEffect, useState } from "react";
import {
  type CloudPreference,
  type CloudPrompt,
  cloudPreferences,
  pullCompleteEncryptedSync,
  readCachedSync,
  startCloudSession,
} from "../../../platform/sdk/src/privacy";
import type { Program } from "../../../platform/sdk/src/program";
import type { RecordContext } from "../../../platform/sdk/src/records";
import { confirmAttachment } from "./AttachmentAccess";
import { encryptedAction } from "./StorageFiles";
import { VaultPolicyPanel } from "./VaultPolicyPanel";
import { PendingManage, useCloudManagement } from "./VisitPanel";
import { browserBackend } from "./browser/connection";
import { native, rpc } from "./connection";

type Preference = CloudPreference & { label?: string; kind?: string };
function Preferences({ local }: { local: boolean }) {
  const [rows, list] = useState<Preference[]>();
  const [note, report] = useState("");
  const [working, wait] = useState(false);
  const { task: manageTask, start, clear } = useCloudManagement();
  const service = cloudPreferences(rpc);
  async function refresh(outcome = "") {
    wait(true);
    report(outcome);
    try {
      list(local ? await rpc<Preference[]>("localPrivacyPreferences") : await service.list());
    } catch {
      const error = local
        ? "无法读取本机偏好，请核对当前账号的数据保留设置。"
        : "无法核对云端偏好，请检查连接和登录状态。";
      report(outcome + error);
    } finally {
      wait(false);
    }
  }
  async function managePreference(object?: string) {
    if (working || manageTask) return;
    wait(true);
    report("");
    try {
      if (local) {
        const res = await rpc<{ changed?: boolean; clearedLocal?: string[] }>(
          "manageLocalPermissions",
          { ...(browserBackend() ? { kind: "privacy" } : {}), ...(object ? { object } : {}) },
        );
        if (res.changed) {
          report("已在独立本机管理界面清除永久免提醒。已有资料保留，后续将恢复提醒。");
          list(await rpc<Preference[]>("localPrivacyPreferences"));
        } else {
          report("未更改本机偏好。");
        }
        return;
      }
      await start({ kind: "privacy", object });
    } catch {
      report(
        local
          ? "无法打开独立本机管理界面，请重试。"
          : "无法打开酒店独立云端管理页，请确认当前为有效交互登录。",
      );
    } finally {
      wait(false);
    }
  }
  return (
    <section
      className="stack"
      aria-label={local ? "本机读取提醒（只读状态）" : "云端读取提醒（只读状态）"}
    >
      <h3>{local ? "本机读取提醒" : "云端读取提醒"}</h3>
      <div className="row">
        <Button onClick={() => void refresh()} disabled={working}>
          {local ? "查看本机偏好" : "查看云端偏好"}
        </Button>
        <Button
          appearance="secondary"
          onClick={() => void managePreference()}
          disabled={working || !!manageTask}
        >
          {local ? "在独立管理界面管理本机偏好" : "在酒店独立页管理云端偏好"}
        </Button>
      </div>
      {manageTask && (
        <PendingManage
          task={manageTask}
          onDone={(msg) => {
            clear();
            void refresh(msg);
          }}
          onClose={clear}
        />
      )}
      {rows?.length === 0 && <p>没有记住的选择。</p>}
      {rows?.map((item) => (
        <div key={item.object} className="stack">
          <strong dir="auto">
            {item.title || item.dream} · {item.label || item.resource}
          </strong>
          <span>状态：已记住永久免提醒（仅可在独立更高层级界面清除）</span>
          <span>用途（造梦者声明）　{item.declaration.purpose}</span>
          <span>包含内容（造梦者声明）　{item.declaration.contents.join("、")}</span>
          <div className="row">
            <Button
              disabled={working || !!manageTask}
              onClick={() => void managePreference(item.object)}
            >
              {local ? "在独立界面管理此项" : "在酒店独立页管理此项"}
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
      <p>
        按数据库或文件夹分别只读展示。普通业务前端无权直接清除永久免提醒，请通过独立更高层级界面管理；清除后恢复提醒并轮换云端同步密钥，已保存资料保留。
      </p>
      {native && <VaultPolicyPanel product="traveler" />}
      {(native || browserBackend()) && <Preferences local />}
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
  identity: RecordContext & { readonly dreamCall?: string; readonly issuingModule?: string },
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
  const cloud = new Map<string, Promise<Group>>();
  const separate = new Map<string, Promise<Group>>();
  // The operation ticket belongs to this dispatch, never to the reusable
  // privacy run. Standalone host maintenance does not inherit a guest ticket.
  function business<T>(command: string, data?: unknown) {
    const ticket = identity.dreamCall;
    return rpc<T>(command, ticket ? { ...(data as object), dreamCall: ticket } : data);
  }
  async function begin(resource: string, issuingModule: string): Promise<Group> {
    let scoped = false;
    const api = await startCloudSession(
      async <T,>(command: string, data?: unknown) => {
        if (command === "privacyRead") return business<T>(command, data);
        if (!native || (command !== "startPrivacyRun" && command !== "endPrivacyRun"))
          return rpc<T>(command, data);
        const value = await rpc<T & { resourceBound?: boolean }>(command, {
          ...(data as object),
          resource,
        });
        if (command === "startPrivacyRun") scoped = value.resourceBound === true;
        return value;
      },
      { ...identity, issuingModule },
      source,
      open,
      abort.signal,
    );
    return { api, resource: scoped ? resource : undefined };
  }
  async function forResource(resource: string) {
    const { issuingModule } = issuer();
    const pending = cloud.get(issuingModule) ?? begin(resource, issuingModule);
    cloud.set(issuingModule, pending);
    const initial = await pending.catch((error) => {
      if (cloud.get(issuingModule) === pending) cloud.delete(issuingModule);
      throw error;
    });
    if (closed || abort.signal.aborted || cloud.get(issuingModule) !== pending)
      throw Error("PRIVACY_CONTEXT_CHANGED");
    if (!initial.resource || initial.resource === resource) return initial.api;
    const key = JSON.stringify([issuingModule, resource]);
    const group = separate.get(key) ?? begin(resource, issuingModule);
    separate.set(key, group);
    const result = await group.catch((error) => {
      if (separate.get(key) === group) separate.delete(key);
      throw error;
    });
    if (closed || abort.signal.aborted || separate.get(key) !== group)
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
        (prompt.mode !== "external" && prompt.mode !== "internal") ||
        prompt.transport !== "direct" ||
        target.protocol !== "https:" ||
        (target.origin === location.origin && info.webIsolation !== "firefox-container") ||
        info.approvalOrigin !== target.origin ||
        !/^[0-9a-f-]{36}$/.test(prompt.id) ||
        target.href !== `${target.origin}/_ddh/privacy/${prompt.id}`
      )
        throw Error("PRIVACY_LOGIN_REQUIRED");
    }
    if (closed || abort.signal.aborted) throw Error("PRIVACY_CONTEXT_CHANGED");
    publish({
      url: !native || prompt.mode === "external" ? prompt.url : undefined,
      promptId: prompt.id,
      expires: prompt.expires,
      cancel: closeRequest,
    });
  }
  function closeRequest() {
    abort.abort();
    for (const group of [...cloud.values(), ...separate.values()])
      if (group) void group.then((x) => x.api.close()).catch(() => {});
    separate.clear();
    cloud.clear();
    publish();
  }
  function issuer() {
    const issuingModule = identity.issuingModule;
    if (!issuingModule) throw Error("LOCAL_BACKEND_REQUIRED");
    const layer = program.layers[issuingModule];
    if (layer?.role !== "local" || !layer.sha256) throw Error("LOCAL_BACKEND_REQUIRED");
    return { issuingModule, localDigest: layer.sha256 };
  }
  async function syncPull(resource?: string) {
    if (closed) throw Error("PRIVACY_CONTEXT_CHANGED");
    if (!native && !browserBackend()) throw Error("UNSUPPORTED_HOST");
    if (abort.signal.aborted) abort = new AbortController();
    const current = abort;
    const ticket = resource ? identity.dreamCall : undefined;
    const pulled = await pullCompleteEncryptedSync(
      <T,>(cmd: string, data?: unknown) =>
        rpc<T>(cmd, ticket ? { ...(data as object), dreamCall: ticket } : data),
      identity,
      resource,
      current.signal,
    );
    if (closed || current !== abort || current.signal.aborted)
      throw Error("PRIVACY_CONTEXT_CHANGED");
    return {
      epoch: pulled.epoch,
      dream: pulled.dream,
      paused: pulled.paused ?? [],
      objects: pulled.objects.map((o) => ({
        objectId: o.objectId,
        resource: o.resource,
        kind: o.kind,
        keyVersion: o.keyVersion,
        itemCount: o.items.length,
      })),
    };
  }
  return {
    syncPull,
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
      if (operation.kind === "syncPull" || operation.kind === "syncCachedRead") {
        if (
          item.location !== "cloud" ||
          item.classification !== "private" ||
          item.encrypted ||
          item.encryption === "server_password_wrapped" ||
          (item.kind !== "database" && item.kind !== "folder")
        )
          throw Error("OPERATION_DENIED");
        if (operation.kind === "syncPull") {
          const pulled = await syncPull(item.id);
          const matched = pulled.objects.find((o) => o.resource === item.id);
          return {
            epoch: pulled.epoch,
            resource: item.id,
            keyVersion: matched?.keyVersion ?? 0,
            itemCount: matched?.itemCount ?? 0,
          };
        }
        if (!native && !browserBackend()) throw Error("UNSUPPORTED_HOST");
        const { issuingModule, localDigest } = issuer();
        const readArgs = (run?: string, cacheRequest?: string) =>
          readCachedSync(business, {
            dream: identity.dream,
            digest: identity.digest,
            epoch: identity.epoch,
            resource: item.id,
            issuingModule,
            localDigest,
            cacheRequest,
            ...(run ? { run } : {}),
          });
        if (operation.authorize === false) {
          const existing =
            separate.get(JSON.stringify([issuingModule, item.id])) ?? cloud.get(issuingModule);
          const activeRun = existing
            ? await existing.then((g) => g.api.run).catch(() => undefined)
            : undefined;
          return readArgs(activeRun);
        }
        if (abort.signal.aborted) abort = new AbortController();
        const current = abort;
        try {
          const session = await forResource(item.id);
          if (closed || current !== abort || current.signal.aborted)
            throw Error("PRIVACY_CONTEXT_CHANGED");
          try {
            return await readArgs(session.run);
          } catch (err) {
            if (!(err instanceof Error) || err.message !== "SYNC_KEY_REQUIRED") throw err;
          }
          const cacheRequest = await session.authorizeCacheRead(item.id);
          if (closed || current !== abort || current.signal.aborted)
            throw Error("PRIVACY_CONTEXT_CHANGED");
          return await readArgs(session.run, cacheRequest);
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
      }
      if (operation.kind === "cacheGet" || operation.kind === "cacheClear") {
        if (!native && !browserBackend()) throw Error("UNSUPPORTED_HOST");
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
        if ((!native && !browserBackend()) || program.requirements.localState === item.id)
          throw Error("OPERATION_DENIED");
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
        return business("records", {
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
