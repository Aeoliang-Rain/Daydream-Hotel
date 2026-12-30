import { Button, Checkbox, Field, Input, Select, Textarea } from "@fluentui/react-components";
import { useEffect, useRef, useState } from "react";
import {
  type ConnectionDraft,
  type ConnectionInput,
  type ConnectionPolicy,
  ConnectionScopeError,
  type InviteField,
  decodeInvite,
  encodeInvite,
  inviteFields,
  readConnection,
  validConnectionPolicy,
} from "./connectionInvite";
import "./ConnectionForm.css";

export type { ConnectionDraft, ConnectionPolicy } from "./connectionInvite";

const product = import.meta.env.VITE_PRODUCT ?? "traveler";

type Props = {
  architecture: "native" | "browser" | "compatibility";
  site?: "hotel" | "universal";
  connection?: ConnectionPolicy;
  initialEntry?: string;
  // Directory hints only. Opening another site needs a separate user action.
  onOtherEntry?: (entry: string) => void;
  onClearOtherEntry?: () => void;
  onConnect: (draft: ConnectionDraft) => void | Promise<void>;
  busy?: boolean;
  error?: string;
};

function message(error: unknown) {
  if (error instanceof ConnectionScopeError) {
    const name = error.field && error.field.length <= 64 ? ` ${error.field}` : "";
    switch (error.message) {
      case "CONNECTION_ENTRY":
        return "酒店入口与本站选定的酒店不符。请核对酒店或更换站点。";
      case "CONNECTION_PROXY":
        return "本站未开放此代理地址。请改用允许的代理或移除代理。";
      case "CONNECTION_HEADERS":
        return `本站未开放请求头${name}。请移除该字段后重试。`;
      case "CONNECTION_COOKIES":
        return `本站未开放 Cookie${name}。请移除该字段后重试。`;
    }
  }
  switch (error instanceof Error && error.message) {
    case "INVITE_ENCODING":
      return "无法解码。请粘贴完整的单行 Base64 邀请。";
    case "INVITE_VERSION":
      return "无法识别此邀请的类型或版本。";
    case "INVITE_EMPTY":
      return "邀请中没有连接参数。";
    case "CONNECTION_SIZE":
      return "连接配置过大。邀请文本最多为 64 KiB。";
    case "CONNECTION_FORMAT":
      return "连接配置格式有误或含有未支持的字段。";
    case "CONNECTION_DUPLICATE":
      return "配置含有重名字段或嵌套对象，请检查后重试。";
    case "CONNECTION_JSON":
      return "请检查请求头的 JSON 格式。";
    case "CONNECTION_ENTRY":
      return "请检查酒店入口。邀请仅支持 HTTPS 根地址，使用 Web 时须与本站选定的酒店一致。";
    case "CONNECTION_PROXY":
      return "请检查代理地址和站点范围。邀请只能分享不含账号和密码的 HTTPS 代理。";
    case "CONNECTION_HEADERS":
      return "请求头格式有误、不可分享或超出站点允许范围。";
    case "CONNECTION_COOKIES":
      return "Cookie 格式有误、不可分享或超出站点允许范围。";
    case "CONNECTION_PRODUCT":
      return "X-Hotel-Product 与当前客户端不匹配。请使用对应产品的邀请。";
    default:
      return "连接未完成。请检查酒店地址、网络配置和软件支持范围。";
  }
}

function InviteCopy({ selected }: { selected: InviteField[] }) {
  const [note, setNote] = useState("");
  const [show, setShow] = useState(false);
  if (!selected.length) return <output>请至少选择一项。</output>;
  let text: string;
  try {
    text = encodeInvite(selected, product);
  } catch (reason) {
    return <p role="alert">{message(reason)}</p>;
  }
  return (
    <>
      <p>接收人可以还原所选内容。请核对每一项，只分享公开路由信息。</p>
      <div className="row">
        <Button
          type="button"
          appearance="primary"
          onClick={async (event) => {
            if (!event.isTrusted) return;
            try {
              await navigator.clipboard.writeText(text);
              setNote("已复制邀请。");
            } catch {
              setNote("无法自动复制，请手动复制下方文本。");
              setShow(true);
            }
          }}
        >
          复制邀请
        </Button>
        <Button type="button" onClick={() => setShow(!show)}>
          {show ? "隐藏邀请文本" : "显示邀请文本"}
        </Button>
      </div>
      {note && <output>{note}</output>}
      {show && (
        <Field label="Base64 邀请文本">
          <Textarea
            readOnly
            rows={3}
            autoComplete="off"
            spellCheck={false}
            autoCapitalize="off"
            autoCorrect="off"
            value={text}
            onFocus={(e) => e.currentTarget.select()}
          />
        </Field>
      )}
    </>
  );
}

function InviteGenerator({ fields, close }: { fields: InviteField[]; close: () => void }) {
  const entry = fields.filter((item) => item.kind === "entry");
  const [selected, choose] = useState(entry);
  // Always preserve declaration order, independent of the order of clicks.
  const chosen = fields.filter((item) => selected.includes(item));
  return (
    <section className="stack connectionPanel">
      <h2>生成邀请</h2>
      <p>仅列出本次草稿中的公开路由选项。其他设置和账号资料不会加入邀请。</p>
      {fields.length > 0 ? (
        <>
          <div className="row">
            <Button type="button" size="small" onClick={() => choose(fields)}>
              全选
            </Button>
            <Button
              type="button"
              size="small"
              disabled={!entry.length}
              onClick={() => choose(entry)}
            >
              仅入口
            </Button>
            <Button type="button" size="small" onClick={() => choose([])}>
              全不选
            </Button>
          </div>
          <div>
            {fields.map((item) => (
              <Checkbox
                key={`${item.kind}:${item.name}`}
                checked={selected.includes(item)}
                label={`${
                  (item.kind === "cookies" ? "Cookie " : item.kind === "headers" ? "请求头 " : "") +
                  item.name
                } · ${item.value}`}
                onChange={(_, { checked }) =>
                  choose(checked ? [...selected, item] : selected.filter((s) => s !== item))
                }
              />
            ))}
          </div>
          <output>
            已选 {chosen.length} / {fields.length} 项
          </output>
          {!!chosen.length && !chosen.some((field) => field.kind === "entry") && (
            <p>未选择酒店入口。接收人需要补填入口或确认站点固定的酒店。</p>
          )}
          <InviteCopy
            key={fields.map((field) => Number(chosen.includes(field))).join("")}
            selected={chosen}
          />
        </>
      ) : (
        <p>还没有可分享的字段。请先填写酒店入口或公开路由参数。</p>
      )}
      <Button type="button" onClick={close}>
        返回连接设置
      </Button>
    </section>
  );
}

function routeExample(policy?: ConnectionPolicy) {
  if (!policy) return JSON.stringify({ "X-Hotel-Product": product, Cookie: "ddh_route=hotel" });
  // Web supplies the product itself. Only demonstrate public route labels
  // the site has explicitly made editable, never private header names.
  const route = policy.headers.find((name) => /^x-route(?:-group)?$/i.test(name));
  const cookie = policy.cookies.find((name) => name === "ddh_route" || name === "route_group");
  return JSON.stringify({
    ...(route && { [route]: "blue" }),
    ...(cookie && { Cookie: `${cookie}=blue` }),
  });
}

function Advanced({
  input,
  policy,
  busy,
  change,
}: {
  input: ConnectionInput;
  policy?: ConnectionPolicy;
  busy: boolean;
  change: (next: ConnectionInput) => void;
}) {
  return (
    <div className="stack connectionPanel">
      <Field label="代理地址">
        {policy ? (
          <Select
            name="proxy"
            disabled={busy || !policy.proxies.length}
            value={input.proxy}
            onChange={(e) => change({ ...input, proxy: e.target.value })}
          >
            <option value="">直连</option>
            {policy.proxies.map((address) => (
              <option key={address}>{address}</option>
            ))}
          </Select>
        ) : (
          <Input
            type="url"
            spellCheck={false}
            autoCapitalize="off"
            autoCorrect="off"
            name="proxy"
            autoComplete="off"
            disabled={busy}
            value={input.proxy}
            onChange={(e) => change({ ...input, proxy: e.target.value })}
          />
        )}
      </Field>
      <Field label="自定义请求头与 Cookie（JSON）">
        <Textarea
          name="headers"
          rows={4}
          autoComplete="off"
          spellCheck={false}
          autoCapitalize="off"
          autoCorrect="off"
          disabled={busy || (!!policy && !policy.cookies.length && !policy.headers.length)}
          value={input.headers}
          placeholder={routeExample(policy)}
          onChange={(e) => change({ ...input, headers: e.target.value })}
        />
      </Field>
      {policy && (
        <p>
          站点允许的请求头为 {policy.headers.join("、") || "无"}，允许的 Cookie 为{" "}
          {policy.cookies.join("、") || "无"}。站点自动填写产品请求头。
        </p>
      )}
      <p>
        可分享的自定义项需在名称中用连字符或下划线单列 route 或 public，例如
        X-Route-Group、route_group。仅填写公开标签，切勿填写登录凭据。
      </p>
    </div>
  );
}

function previewDraft(input: ConnectionInput, policy?: ConnectionPolicy) {
  try {
    return { draft: readConnection(input, product, policy, true) };
  } catch (error) {
    return { error: message(error) };
  }
}

function Summary({ draft, address }: { draft: ConnectionDraft; address: string }) {
  const { entry, proxy, headers } = draft;
  return (
    <div className="connectionSummary">
      {!entry && <strong>此邀请未指定酒店，请补填入口。</strong>}
      {entry && (address !== entry || entry.length > 24) && <strong>实际连接目标 · {entry}</strong>}
      <p>{proxy ? `代理地址 · ${new URL(proxy).origin}` : "直连"}</p>
      {Object.keys(headers).map((key) =>
        key === "Cookie" ? (
          headers.Cookie?.split(";").map((pair) => {
            const name = pair.trim().split("=")[0];
            return <p key={name}>Cookie {name} · ••••</p>;
          })
        ) : (
          <p key={key}>请求头 {key} · ••••</p>
        ),
      )}
    </div>
  );
}

export function ConnectionForm(props: Props) {
  if (props.architecture !== "native" && !validConnectionPolicy(props.connection))
    return <p role="alert">站点尚未提供连接范围，无法使用邀请。</p>;
  // Discard transient input if the site changes its pinned destination.
  return (
    <Editor key={[props.architecture, props.site, props.connection?.entry].join("|")} {...props} />
  );
}

function Editor({
  architecture,
  connection,
  site,
  initialEntry,
  onOtherEntry,
  onClearOtherEntry,
  onConnect,
  busy = false,
  error,
}: Props) {
  const [input, edit] = useState<ConnectionInput>({
    entry: connection?.entry ?? initialEntry ?? "",
    proxy: "",
    headers: "",
  });
  const [original, remember] = useState<ConnectionInput>();
  const [sharing, share] = useState<InviteField[]>();
  const [pasting, paste] = useState(false);
  const [expanded, expand] = useState(false);
  const [accepted, confirm] = useState(false);
  const [problem, fail] = useState("");
  const [showRemoteError, showError] = useState(true);
  const [notice, inform] = useState("");
  const sending = useRef(false);
  const pasteTarget = useRef<HTMLTextAreaElement>(null);
  const preview = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    if (pasting) pasteTarget.current?.focus();
    else if (original) preview.current?.focus();
  }, [pasting, original]);

  function change(next: ConnectionInput) {
    showError(false);
    confirm(false);
    fail("");
    inform("");
    if (!original && input.entry && next.entry !== input.entry && (input.proxy || input.headers)) {
      edit({ entry: next.entry, proxy: "", headers: "" });
      inform("入口已改变，请重新填写代理、请求头和 Cookie。");
    } else edit(next);
  }

  function receive(text: string) {
    if (busy || sending.current) return;
    onClearOtherEntry?.();
    try {
      const draft = decodeInvite(text, product, connection);
      // A new draft starts from the invitation, never from a saved profile.
      remember(original ?? input);
      showError(false);
      confirm(false);
      fail("");
      inform("");
      edit({
        entry: draft.entry,
        proxy: draft.proxy,
        headers: Object.keys(draft.headers).length ? JSON.stringify(draft.headers, null, 2) : "",
      });
      expand(false);
      paste(false);
    } catch (reason) {
      if (
        site === "universal" &&
        architecture !== "native" &&
        connection &&
        onOtherEntry &&
        reason instanceof ConnectionScopeError &&
        reason.message === "CONNECTION_ENTRY"
      ) {
        // Check the entire invitation without this site's scope. Only the
        // canonical HTTPS origin may leave the form, never the route or text.
        try {
          const { entry } = decodeInvite(text, product);
          if (entry && entry !== new URL(connection.entry).origin) onOtherEntry(entry);
        } catch {
          // Invalid input cannot produce a directory suggestion.
        }
      }
      fail(`${message(reason)} 原有配置保持不变。`);
    }
  }

  function requestPaste() {
    confirm(false);
    fail("");
    paste(true);
  }

  if (sharing) {
    const locked = connection && previewDraft(input, connection).error;
    if (locked)
      return (
        <section className="stack connectionPanel">
          <p role="alert">{locked}</p>
          <Button type="button" onClick={() => share(undefined)}>
            返回连接设置
          </Button>
        </section>
      );
    return <InviteGenerator fields={sharing} close={() => share(undefined)} />;
  }

  if (pasting)
    return (
      <section className="stack connectionPanel">
        <Field label="粘贴 Base64 邀请">
          <Textarea
            ref={pasteTarget}
            disabled={busy}
            value=""
            autoComplete="off"
            spellCheck={false}
            autoCapitalize="off"
            autoCorrect="off"
            placeholder="在此粘贴，自动填入新草稿"
            onPaste={(e) => {
              const text = e.clipboardData?.getData("text/plain");
              if (!text) return;
              e.preventDefault();
              receive(text);
            }}
            onChange={(e) => receive(e.target.value)}
          />
        </Field>
        <p>此处只在本机解析。核对并确认前，邀请不会用于连接或登录。</p>
        {problem && <p role="alert">{problem}</p>}
        <Button
          type="button"
          onClick={() => {
            onClearOtherEntry?.();
            paste(false);
            fail("");
          }}
        >
          取消粘贴
        </Button>
      </section>
    );

  const review = original ? previewDraft(input, connection) : undefined;
  const ready = !original || (!!review?.draft?.entry && accepted);
  const shownError = problem || (showRemoteError && error);
  const advanced = <Advanced input={input} policy={connection} busy={busy} change={change} />;
  return (
    <form
      className="stack connectionForm"
      data-invite={!!original}
      autoComplete="off"
      onSubmit={async (event) => {
        event.preventDefault();
        if (sending.current || busy || !ready) return;
        sending.current = true;
        fail("");
        try {
          const draft = readConnection(input, product, connection);
          showError(true);
          await onConnect(draft);
        } catch (reason) {
          fail(message(reason));
        } finally {
          sending.current = false;
        }
      }}
    >
      {original && (
        <>
          <h2 ref={preview} tabIndex={-1}>
            邀请草稿
          </h2>
          <p>请核实邀请来源和目标。确认后先连接酒店，再登录自己的账号。</p>
        </>
      )}
      {architecture === "native" && !original && (
        <>
          <h1>连接酒店</h1>
          <p>
            首次连接仅读取酒店公开信息。入口会收到网络地址、请求时间和客户端连接信息，请先确认目标可信。
          </p>
        </>
      )}
      {architecture === "compatibility" && (
        <p>确认后，站点会收到所选参数，仅用于从站点连接酒店。浏览器到站点的连接不变。</p>
      )}
      {architecture === "browser" && <p>确认后，由浏览器内的酒店本地后端使用这些参数连接酒店。</p>}
      <Field label="酒店服务入口">
        <Input
          type="url"
          spellCheck={false}
          autoCapitalize="off"
          autoCorrect="off"
          required
          disabled={busy}
          readOnly={!!connection}
          autoComplete="off"
          value={input.entry}
          onChange={(e) => {
            if (!connection) change({ ...input, entry: e.target.value });
          }}
          placeholder="https://hotel.example"
        />
      </Field>
      {connection && !original && (
        <p>{site === "hotel" ? "本站仅连接本酒店。" : "本页仅连接目录中已选的酒店。"}</p>
      )}
      {original ? (
        <section className="stack connectionPanel">
          {review?.draft ? (
            <Summary draft={review.draft} address={input.entry} />
          ) : (
            <p role="alert">{review?.error}</p>
          )}
          <div className="row">
            <Button
              type="button"
              disabled={busy}
              aria-expanded={expanded}
              onClick={() => expand(!expanded)}
            >
              {expanded ? "隐藏参数值" : "查看或编辑参数"}
            </Button>
            <Button type="button" appearance="subtle" disabled={busy} onClick={requestPaste}>
              粘贴其他邀请
            </Button>
          </div>
          {expanded && advanced}
          <Checkbox
            disabled={busy || !review?.draft?.entry}
            checked={accepted}
            label="我已核对目标和参数，同意用于本次连接"
            onChange={(_, data) => confirm(!!data.checked)}
          />
        </section>
      ) : (
        <details>
          <summary>高级连接设置</summary>
          {advanced}
        </details>
      )}
      {!original && (
        <div className="row">
          <Button type="button" disabled={busy} onClick={requestPaste}>
            使用邀请
          </Button>
          <Button
            type="button"
            disabled={busy}
            onClick={() => {
              fail("");
              try {
                share(inviteFields(readConnection(input, product, connection, true), product));
              } catch (reason) {
                fail(message(reason));
              }
            }}
          >
            生成邀请
          </Button>
        </div>
      )}
      {notice && <output>{notice}</output>}
      {shownError && <p role="alert">{shownError}</p>}
      <div className="row">
        <Button type="submit" disabled={busy || !ready} appearance="primary">
          {busy ? "正在连接…" : original ? "确认并连接" : "连接酒店"}
        </Button>
        {original && (
          <Button
            type="button"
            disabled={busy}
            onClick={() => {
              edit(original);
              remember(undefined);
              showError(false);
              confirm(false);
              expand(false);
              fail("");
            }}
          >
            取消邀请
          </Button>
        )}
      </div>
    </form>
  );
}
