import {
  Button,
  Field,
  Portal,
  PortalMountNodeProvider,
  Select,
  Title3,
} from "@fluentui/react-components";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { Account, Listing } from "../../../platform/sdk/src/client";
import { AttachmentAccess } from "./AttachmentAccess";
import { Devices } from "./Devices";
import type { Dialogs, Prompt } from "./secure-host";
import type { PrivateFile } from "./secure-media";

const scopes = {
  read: "向梦境提供此会话可解密的正文。它可以保存内容，撤权无法收回已交付的副本。",
  send: "允许梦境在这次会话授权有效时发送消息。不会逐条询问。添加附件仍由你选择。",
};
const titles = {
  attachment: "确认附件读取权限",
  storage: "旅者文件与记录",
  pick: "选择本机附件",
  preview: "受保护的附件",
  export: "确认导出明文副本",
  authorize: "选择加密会话",
  verify: "核验当前设备",
  recovery: "找回加密历史",
  managerUnavailable: "此会话无法继续同步成员",
  membershipChanged: "本机的成员变更尚未确认",
  deliveryUnknown: "暂时无法核对发送结果",
  invite: "邀请旅者加入会话",
  remove: "移出会话",
  retract: "撤回这条内容",
  discard: "放弃本机重试",
};
function PrivatePreview({ file }: { file: PrivateFile }) {
  const [large, zoom] = useState(false);
  const [url, set] = useState("");
  const [failed, fail] = useState(false);
  useEffect(() => {
    let live = true;
    const reader = new FileReader();
    fail(false);
    set("");
    reader.onload = () => {
      if (live) set(String(reader.result));
    };
    reader.onerror = () => {
      if (live) fail(true);
    };
    if (file.image)
      void file
        .image(large)
        .then((blob) => {
          if (live) reader.readAsDataURL(blob);
        })
        .catch(() => {
          if (live) fail(true);
        });
    return () => {
      live = false;
      reader.abort();
    };
  }, [file, large]);
  if (!file.image) return <p>此类附件仅显示文件信息。导出明文需要独立授权。</p>;
  if (failed) return <p role="alert">附件无法核验或解密。</p>;
  if (!url) return <p>正在本机解密…</p>;
  return (
    <div className="stack">
      <img
        draggable={false}
        src={url}
        alt={large ? "本机高清预览" : "加密基础缩略图"}
        style={{
          width: large ? "100%" : "160px",
          maxWidth: "100%",
          maxHeight: "45vh",
          objectFit: "contain",
          alignSelf: "center",
        }}
      />
      <Button onClick={() => zoom(!large)}>{large ? "收起大图" : "在本机查看大图"}</Button>
    </div>
  );
}
function ProtectedPanel({
  p,
  entry,
  account,
  answer,
}: { p: Prompt; entry: Listing; account: Account; answer: (v: string | null) => void }) {
  const [selected, pick] = useState<File>();
  const [room, choose] = useState("");
  const target = "session" in p ? p.session : null;
  const close = () => answer(null);
  const info =
    (p.kind === "storage" && p.action === "preview") ||
    p.kind === "preview" ||
    p.kind === "verify" ||
    p.kind === "managerUnavailable" ||
    p.kind === "membershipChanged" ||
    p.kind === "deliveryUnknown" ||
    p.kind === "recovery";
  const label =
    p.kind === "attachment"
      ? "更新授权"
      : info
        ? "完成"
        : p.kind === "storage"
          ? p.action === "membership"
            ? p.history === "revoke"
              ? "撤销授权"
              : "确认授权"
            : p.action === "share"
              ? p.member
                ? "分享此版本"
                : "同步到可信设备"
              : p.action === "remove"
                ? "删除"
                : p.action === "upload"
                  ? "仅本次上传"
                  : "选择文件"
          : p.kind === "export"
            ? "导出明文"
            : p.kind === "authorize"
              ? "授权五分钟"
              : p.kind === "discard"
                ? "放弃重试"
                : p.kind === "retract"
                  ? "确认撤回"
                  : p.kind === "invite"
                    ? "确认邀请"
                    : p.kind === "remove"
                      ? "确认移出"
                      : "加密并发送";
  const modal = useRef<HTMLDialogElement | null>(null);
  const [mountNode, setMountNode] = useState<HTMLDialogElement | undefined>(undefined);
  const attach = useCallback((el: HTMLDialogElement | null) => {
    modal.current = el;
    setMountNode(el ?? undefined);
  }, []);
  useLayoutEffect(() => {
    const dialog = modal.current;
    if (!dialog || typeof dialog.showModal !== "function") {
      answer(null);
      return;
    }
    try {
      if (!dialog.open) dialog.showModal();
    } catch {
      answer(null);
      return;
    }
    return () => {
      if (dialog.open && typeof dialog.close === "function") dialog.close();
    };
  }, [answer]);
  return (
    <Portal>
      <dialog
        ref={attach}
        data-ddh-private="true"
        className="privateView"
        aria-label={titles[p.kind]}
        onCancel={(event) => {
          event.preventDefault();
          close();
        }}
      >
        {mountNode && (
          <PortalMountNodeProvider value={mountNode}>
            <Title3 as="h2">{titles[p.kind]}</Title3>
            <div className="privateBody">
              <p>
                白日梦酒店 · {account.name} · {entry.title} {entry.version}
              </p>
              {target && <p>会话 {target}</p>}
              {p.kind === "attachment" && <AttachmentAccess request={p} />}
              {p.kind === "storage" && (
                <>
                  <p>
                    {p.resource.location === "local" ? "仅此设备" : "酒店同步"} ·{" "}
                    <bdi>{p.resource.label}</bdi>
                  </p>
                  {p.action === "pick" && (
                    <Field label="选择要保存的文件" hint="最多 16 MiB，含基础缩略图。">
                      {(control) => (
                        <input
                          {...control}
                          type="file"
                          onChange={(e) => pick(e.currentTarget.files?.[0])}
                        />
                      )}
                    </Field>
                  )}
                  {p.action === "upload" && (
                    <>
                      <p>
                        允许将 <bdi>{p.name}</bdi>（{p.bytes} 字节）加密后上传到此文件夹吗？
                      </p>
                      <p>
                        仅本次涵盖这份文件和对应版本。长期允许适用于本账号在本梦境中的后续上传，可在权限设置中撤销。
                      </p>
                    </>
                  )}
                  {p.action === "preview" && (
                    <>
                      <p>
                        <bdi>{p.file.name}</bdi> · {p.file.bytes} 字节
                      </p>
                      <PrivatePreview file={p.file} />
                    </>
                  )}
                  {p.action === "membership" && (
                    <>
                      <p>
                        对象 {p.object}
                        <br />
                        当前版本 {p.revision}
                        <br />
                        梦境成员 {p.member}
                      </p>
                      <p>
                        {p.history === "revoke" ? (
                          "停止该成员继续读取这个对象和获取新版本。"
                        ) : p.history === "future" ? (
                          "仅允许读取授权后新增的版本。"
                        ) : p.history === "current" ? (
                          "允许读取当前版本和后续版本，不包含更早的修订。"
                        ) : p.historyWindow ? (
                          <>
                            允许读取以下时段内的历史修订和授权后新增的版本。
                            <br />从 {new Date(p.historyWindow[0]).toISOString()} 起，到{" "}
                            {new Date(p.historyWindow[1]).toISOString()} 之前（UTC）。
                          </>
                        ) : (
                          "允许读取本对象所有可恢复的历史修订和后续版本。"
                        )}
                      </p>
                      {p.history !== "revoke" && (
                        <p>
                          新版本可能包含较早写入的内容。已有版本需要逐一确认分享，缺少密钥时无法读取。
                        </p>
                      )}
                      <p>本次选择会替换此前的授权。已解密或保存的副本无法远程收回。</p>
                    </>
                  )}
                  {(p.action === "share" || p.action === "remove") && (
                    <>
                      <p>
                        对象 {p.object}
                        <br />
                        版本 {p.revision}
                      </p>
                      <p>
                        {p.action === "share" ? (
                          p.member ? (
                            <>
                              将此版本分享给梦境成员 {p.member}{" "}
                              当前的可信设备。版本可能包含较早写入的内容。已保存的副本无法远程收回。
                            </>
                          ) : (
                            "将这个版本的读取权限补发给此旅者当前的可信设备。已保存的副本无法远程收回。"
                          )
                        ) : (
                          "删除此对象后可能无法通过回档找回。其他设备已保存的副本不会随之删除。"
                        )}
                      </p>
                    </>
                  )}
                </>
              )}
              {p.kind === "authorize" && (
                <>
                  <p>{scopes[p.access]}</p>
                  {p.remoteBusiness && (
                    <p>
                      兼容性 Web 的梦境本地模块在站点服务器运行。
                      {p.access === "read"
                        ? "授权后，模块能收到本机解密的消息正文。"
                        : "站点会处理发信内容及本机待确认的消息编号。"}
                      请确认你信任这个站点。
                    </p>
                  )}
                  <p>
                    梦境声明用途 <bdi>{p.purpose}</bdi>
                  </p>
                  <p>酒店可见会话成员、设备、操作时间和密文大小。内容仅在已授权的设备解密。</p>
                  <p>
                    确认后，本设备将申请加入所选会话。新加入或重新加入的设备只能读取加入后的消息。
                    本次授权到期后，设备仍留在会话中。再次读写需要重新授权。
                  </p>
                  {p.access === "send" && (
                    <p>
                      房主账号已加入会话的可信设备可以同步已确认的成员名单，并在发送前移除已失去资格的设备。
                    </p>
                  )}
                  <Field label="选择本次允许的会话">
                    <Select value={room} onChange={(_, d) => choose(d.value)}>
                      <option value="">请选择</option>
                      {p.rooms.map((r) => (
                        <option key={r.session} value={r.session}>
                          {r.owner ? "我的会话" : r.joined ? "已加入" : "接受邀请并加入"} ·{" "}
                          {r.session}
                        </option>
                      ))}
                      {p.access === "send" && <option value="create">新建加密会话</option>}
                    </Select>
                  </Field>
                </>
              )}
              {(p.kind === "invite" || p.kind === "remove") && (
                <p>
                  {p.kind === "invite"
                    ? "邀请以下梦境成员，加入后可接收新消息。"
                    : "移出以下梦境成员，已收到的副本可能仍然保留。"}
                  <br />
                  <bdi>{p.member}</bdi>
                </p>
              )}
              {p.kind === "verify" && <Devices account={account} />}
              {p.kind === "managerUnavailable" && (
                <p>
                  房主账号已没有能管理此会话的设备，无法再发送消息或增减成员。请在发送授权时选择“新建加密会话”。
                  仍获授权的设备可以查看已有消息，新会话不会继承旧会话的历史。
                </p>
              )}
              {p.kind === "membershipChanged" && (
                <p>
                  成员名单已改变。请联网后重新同步会话。若仍无法继续，请改用房主账号下已加入此会话的其他可信设备管理成员。
                  也可以新建加密会话，新会话不会继承旧会话的历史。
                </p>
              )}
              {p.kind === "deliveryUnknown" && (
                <p>
                  没有收到送达回执。请重新联网后先同步会话，核对消息或附件是否已送达，再决定是否重试。
                </p>
              )}
              {p.kind === "recovery" && (
                <p>
                  当前没有恢复任何消息。请保留仍能读取历史的设备。重新核验设备无法找回丢失的密钥，
                  新加入会话的设备也无法取得更早的消息。此版本尚不支持导入历史恢复材料。
                </p>
              )}
              {p.kind === "pick" && (
                <>
                  <p>
                    酒店只收到加密文件和缩略图。原件会保留文件内的定位等信息。加密后总大小上限为 16
                    MiB。
                  </p>
                  <Field label="选择要加密的附件">
                    {(control) => (
                      <input
                        {...control}
                        type="file"
                        onChange={(e) => pick(e.currentTarget.files?.[0])}
                      />
                    )}
                  </Field>
                </>
              )}
              {(p.kind === "preview" || p.kind === "export") && (
                <>
                  <p>
                    <bdi>{p.file.name}</bdi> · {p.file.bytes} 字节
                  </p>
                  {p.kind === "preview" ? (
                    <PrivatePreview file={p.file} />
                  ) : (
                    <p>
                      将文件解密至本机下载目录，添加 .bin
                      后缀。其他有权访问该目录的程序也能读取，撤权不会删除副本。请核实来源后再打开。
                    </p>
                  )}
                </>
              )}
              {"recipients" in p && (
                <p>发送范围为当前已核验的 {p.recipients} 台设备。名单变化后须重新确认。</p>
              )}
              {p.kind === "discard" && (
                <p>
                  只移除本机的重试副本。酒店可能已经收存，放弃重试不会撤回消息。若酒店尚未收存，这份副本将无法找回。消息编号{" "}
                  {p.id}
                </p>
              )}
              {p.kind === "retract" && (
                <p>撤回后，已经看到内容的旅者可能仍有副本。消息编号 {p.id}</p>
              )}
            </div>
            <div className="privateActions">
              {!info && (
                <Button onClick={close}>
                  {p.kind === "storage" && p.action === "upload" ? "拒绝" : "取消"}
                </Button>
              )}
              {p.kind === "storage" && p.action === "upload" && (
                <Button onClick={() => answer("always")}>长期允许上传</Button>
              )}
              <Button
                appearance="primary"
                disabled={
                  (p.kind === "storage" && p.action === "pick" && !selected) ||
                  (p.kind === "pick" && !selected) ||
                  (p.kind === "authorize" && !room)
                }
                onClick={() => {
                  if (p.kind === "storage" && p.action === "upload") return answer("once");
                  if (p.kind === "storage" && p.action === "pick" && selected) p.choose(selected);
                  if (p.kind === "pick" && selected) p.select(selected);
                  answer(p.kind === "authorize" ? room : "confirmed");
                }}
              >
                {label}
              </Button>
            </div>
          </PortalMountNodeProvider>
        )}
      </dialog>
    </Portal>
  );
}
export function useSecureDialog(
  account: Account,
  entry: Listing,
  fallback: { current: HTMLElement | null },
) {
  const [request, show] = useState<Prompt | null>(null);
  const pending = useRef<((v: string | null) => void) | null>(null);
  const opened = useRef(false);
  useEffect(() => {
    if (request) {
      opened.current = true;
      return;
    }
    if (!opened.current) return;
    opened.current = false;
    // A device can be revoked while the dialog owns focus and its trigger
    // is disabled. Restore the guest surface so the host stays accessible.
    const area = fallback.current;
    if (!area?.isConnected) return;
    const focus = () => {
      const doc = area.ownerDocument;
      if (
        !doc.querySelector('[role="alertdialog"],[role="dialog"]') &&
        (doc.activeElement === doc.body || area.closest('[aria-hidden="true"]'))
      )
        area.focus({ preventScroll: true });
    };
    focus();
    const follow = setTimeout(focus, 120);
    return () => clearTimeout(follow);
  }, [request, fallback]);
  const answer = useMemo(
    () => (v: string | null) => {
      const done = pending.current;
      pending.current = null;
      show(null);
      done?.(v);
    },
    [],
  );
  const ui = useMemo<Dialogs>(
    () => ({
      prompt: (p) => {
        if (pending.current) return Promise.reject(Error("DIALOG_IN_USE"));
        return new Promise((resolve) => {
          pending.current = resolve;
          show(p);
        });
      },
      dismiss: () => answer(null),
    }),
    [answer],
  );
  return {
    ui,
    dialog: request && (
      <ProtectedPanel account={account} entry={entry} p={request} answer={answer} />
    ),
  };
}
