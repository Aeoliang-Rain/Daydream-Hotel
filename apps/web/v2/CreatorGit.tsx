import { Button, Checkbox, Field, Input, Select } from "@fluentui/react-components";
import { useEffect, useState } from "react";
import type { Run } from "./CreatorSource";
import { post, windowsClient } from "./connection";

type Scope = { repository: string; branches: string[]; tags: string[] };
type Binding = {
  traveler: string;
  login: string;
  account: number;
  repository: number;
  primary: string;
};
type Identity = { executables: string[]; digest: string };
type Probe = { id: string; repository: string; until: number; identity?: Identity };
type Access = {
  identity: Identity;
  id: string;
  tool: string;
  scope: Scope;
  binding: Binding;
  once: boolean;
  until: number | null;
  last: number;
  used: boolean;
};
type Preview = {
  probe?: string;
  identity?: Identity;
  scope: Scope;
  binding: Binding;
  create: boolean;
  tool: string;
  hours: number;
  lifetime: string;
};
const refs = (text: string) => [
  ...new Set(
    text
      .trim()
      .split(/[\s,，]+/)
      .filter(Boolean),
  ),
];
function duration(row: Access) {
  if (row.used) return "已用完";
  if (!row.until) return "持续至撤销";
  return `${(row.once ? "单次 · " : "") + new Date(row.until * 1000).toLocaleString("zh-CN", { hour12: false })} 到期`;
}
function rights(scope: Scope) {
  return [
    "读取仓库",
    scope.branches.length ? `写入分支 ${scope.branches.join("、")}` : "",
    scope.tags.length ? `写入标签 ${scope.tags.join("、")}` : "",
  ]
    .filter(Boolean)
    .join(" · ");
}

export function CreatorGit({
  hotel,
  run,
  available,
}: { hotel: string; run: Run; available: boolean }) {
  const [open, show] = useState(false);
  const [existing, found] = useState(false);
  useEffect(() => {
    if (!windowsClient || available) return;
    const stop = new AbortController();
    void post("git", { op: "list" }, stop.signal)
      .then((data) => found(data.items.length > 0))
      .catch(() => found(false));
    return () => stop.abort();
  }, [available]);
  if (!available && !existing) return null;
  if (!windowsClient)
    return available ? <p>使用本机 Git 工具时，请在 Windows 造梦空间中授权。</p> : null;
  return (
    <>
      <Button aria-expanded={open} onClick={() => show(!open)}>
        {open ? "收起 Git 授权" : "本机 Git 授权"}
      </Button>
      {open && <Panel hotel={hotel} run={run} available={available} />}
    </>
  );
}
function Panel({ hotel, run, available }: { hotel: string; run: Run; available: boolean }) {
  const [tool, label] = useState("");
  const [repo, name] = useState("");
  const [branches, heads] = useState("");
  const [tags, labels] = useState("");
  const [lifetime, kind] = useState("timed");
  const [hours, limit] = useState("24");
  const [pending, review] = useState<Preview>();
  const [main, allowMain] = useState(false);
  const [tagged, allowTags] = useState(false);
  const [issued, expose] = useState<{ token: string; id: string }>();
  const [result, say] = useState("");
  const [book, refresh] = useState<{
    items: Access[];
    probe?: Probe;
    history?: { at: number; action: "granted" | "revoked"; access: Access }[];
    persistent: boolean;
  }>();
  const probe = book?.probe?.repository === repo.trim() ? book.probe : undefined;
  const [busy, wait] = useState(false);
  const load = async () => refresh(await post("git", { op: "list" }));
  useEffect(() => {
    const signal = new AbortController();
    void post("git", { op: "list" }, signal.signal)
      .then((v) => refresh(v))
      .catch(() => {
        if (!signal.signal.aborted) say("暂时无法读取授权，请检查当前登录。");
      });
    const hide = () => {
      if (document.hidden) expose(undefined);
    };
    document.addEventListener("visibilitychange", hide);
    return () => {
      signal.abort();
      document.removeEventListener("visibilitychange", hide);
    };
  }, []);
  useEffect(() => {
    if (!issued) return;
    const timer = setTimeout(() => expose(undefined), 60000);
    return () => clearTimeout(timer);
  }, [issued]);
  const action = (fn: () => Promise<void>) =>
    run(async () => {
      wait(true);
      say("");
      expose(undefined);
      try {
        await fn();
      } catch {
        say("未能确认操作结果。请核对酒店连接、本人 Forgejo 凭据和仓库权限，刷新后再继续。");
      } finally {
        wait(false);
      }
    });
  const inspect = (create: boolean) =>
    action(async () => {
      const scope = {
        repository: repo.trim(),
        branches: create ? [] : refs(branches),
        tags: create ? [] : refs(tags),
      };
      const { binding } = await post("git", { op: create ? "prepareCreate" : "inspect", scope });
      allowMain(false);
      allowTags(false);
      review({
        scope,
        binding,
        create,
        tool: tool.trim(),
        lifetime,
        hours: Number(hours),
        probe: create ? undefined : probe?.id,
        identity: create ? undefined : probe?.identity,
      });
    });
  const primary = pending?.scope.branches.includes(pending.binding.primary);
  const authorize = () =>
    action(async () => {
      if (!pending) return;
      const { create, identity, ...details } = pending;
      if (!create && !identity) return;
      review(undefined);
      const out = await post("git", {
        op: create ? "create" : "grant",
        ...details,
        primaryConfirmed: main,
        tagsConfirmed: tagged,
      });
      if (create) say("已在本人账号下创建空的私有仓库。需要授权工具时，请单独核对范围。");
      else expose({ token: out.token, id: out.id });
      await load();
    });
  const allowed =
    /^[\w.-]{1,100}\/[\w.-]{1,100}$/.test(repo.trim()) && !repo.trim().endsWith(".git");
  const validTime =
    lifetime !== "timed" ||
    (Number.isInteger(Number(hours)) && Number(hours) >= 1 && Number(hours) <= 8760);
  return (
    <section className="stack" aria-label="本机 Git 授权">
      <h2>本机 Git 授权</h2>
      <p>{hotel} · 仓库操作不会上架梦境。令牌只交给本机工具，勿写入提示词、命令、地址或仓库。</p>
      {book && (
        <small>
          {book.persistent
            ? "退出登录会清除授权。登录过期后需以同一账号重新登录，访问时仍会核验权限。"
            : "此账号未保留登录和本地数据，关闭当前会话后令牌即失效。"}
        </small>
      )}
      {!available ? (
        <p>酒店未启用 Git 转发，已有授权仍可撤销。</p>
      ) : pending ? (
        <div className="stack">
          <h3>{pending.create ? "确认创建私有仓库" : "确认授权范围"}</h3>
          <p>
            旅者 {pending.binding.traveler} · Forgejo {pending.binding.login}（#
            {pending.binding.account}）
          </p>
          <strong>{pending.scope.repository}</strong>
          {!pending.create && (
            <>
              <p>
                工具 {pending.tool} · {rights(pending.scope)} ·{" "}
                {pending.lifetime === "once"
                  ? "单次，有效期一天"
                  : pending.lifetime === "ongoing"
                    ? "持续至撤销"
                    : `${pending.hours} 小时`}
              </p>
              <code>{pending.identity?.executables.join(" → ")}</code>
              <small>SHA-256 {pending.identity?.digest}</small>
              {primary && (
                <Checkbox
                  checked={main}
                  onChange={(_, d) => allowMain(d.checked === true)}
                  label={`单独允许写入默认分支 ${pending.binding.primary}`}
                />
              )}
              {!!pending.scope.tags.length && (
                <Checkbox
                  checked={tagged}
                  onChange={(_, d) => allowTags(d.checked === true)}
                  label={`单独允许写入标签 ${pending.scope.tags.join("、")}`}
                />
              )}
            </>
          )}
          <div className="creatorToolbar">
            <Button
              appearance="primary"
              disabled={busy || (!!primary && !main) || (!!pending.scope.tags.length && !tagged)}
              onClick={authorize}
            >
              {pending.create ? "确认创建" : "签发本地令牌"}
            </Button>
            <Button disabled={busy} onClick={() => review(undefined)}>
              取消
            </Button>
          </div>
        </div>
      ) : (
        <>
          <Field
            label="仓库"
            hint="填写完整的所有者和仓库名，不带 .git。创建仓库仅限本人名下，需账户写入权限。"
          >
            <Input
              disabled={busy}
              placeholder="owner/repo"
              value={repo}
              onChange={(_, v) => name(v.value)}
            />
          </Field>
          <Button
            disabled={busy || !allowed}
            onClick={() =>
              action(async () => {
                await post("git", { op: "identify", repository: repo.trim() });
                await load();
              })
            }
          >
            准备识别本机工具
          </Button>
          {probe &&
            (probe.identity ? (
              <>
                <code>{probe.identity.executables.join(" → ")}</code>
                <small>请核对程序位置和指纹。更新程序或改用其他工具后需要重新授权。</small>
                <code>SHA-256 {probe.identity.digest}</code>
              </>
            ) : (
              <>
                <p>
                  请在三分钟内使用目标工具访问下方识别地址，然后刷新识别结果。识别仅在本机进行，返回
                  403 属正常结果，无需填写密码。
                </p>
                <code>
                  {location.origin}/git/{probe.repository}~{probe.id}.git
                </code>
                <small>命令行可使用 git -c credential.helper= ls-remote 加上该地址。</small>
                <Button disabled={busy} onClick={() => action(load)}>
                  刷新识别结果
                </Button>
              </>
            ))}
          <Field label="本机工具备注" hint="备注只用于识别记录，每次连接都将核对实际调用程序。">
            <Input
              disabled={busy}
              maxLength={32}
              value={tool}
              onChange={(_, v) => label(v.value)}
            />
          </Field>
          <Field label="可写分支" hint="逐项填写完整名称，逗号分隔。分支和标签均留空时仅可读取。">
            <Input disabled={busy} value={branches} onChange={(_, v) => heads(v.value)} />
          </Field>
          <Field label="可写标签">
            <Input disabled={busy} value={tags} onChange={(_, v) => labels(v.value)} />
          </Field>
          <Field label="有效期">
            <Select disabled={busy} value={lifetime} onChange={(_, v) => kind(v.value)}>
              <option value="once">一次协商与传输</option>
              <option value="timed">定时</option>
              <option value="ongoing">持续至撤销</option>
            </Select>
          </Field>
          {lifetime === "timed" && (
            <Field label="小时">
              <Input
                disabled={busy}
                type="number"
                min={1}
                max={8760}
                value={hours}
                onChange={(_, v) => limit(v.value)}
              />
            </Field>
          )}
          <div className="creatorToolbar">
            <Button
              appearance="primary"
              disabled={!probe?.identity || busy || !allowed || !tool.trim() || !validTime}
              onClick={() => inspect(false)}
            >
              核对授权
            </Button>
            <Button disabled={!book || busy || !allowed} onClick={() => inspect(true)}>
              核对建仓
            </Button>
          </div>
        </>
      )}
      {issued && (
        <div>
          <p>
            本地令牌仅本次提供，离开页面或一分钟后隐藏。用户名为 daydream，令牌用作密码，请关闭 Git
            的凭据保存。
          </p>
          <Button
            onClick={() =>
              run(async () => {
                await navigator.clipboard.writeText(issued.token);
                expose(undefined);
                say("已复制，请用后清空剪贴板。");
              })
            }
          >
            复制令牌
          </Button>
          <Button onClick={() => expose(undefined)}>隐藏</Button>
        </div>
      )}
      {result && <output>{result}</output>}
      <div className="creatorToolbar">
        <h3>已授权的工具</h3>
        <Button disabled={busy} onClick={() => action(load)}>
          刷新授权
        </Button>
      </div>
      {book && !book.items.length && <p>暂无授权</p>}
      {book?.items.map((row) => (
        <div key={row.id} className="stack">
          <strong>
            {row.tool} · {row.binding.login} · {row.scope.repository}
          </strong>
          <code>{row.identity.executables.join(" → ")}</code>
          <small>
            {rights(row.scope)} · {duration(row)} ·{" "}
            {row.last
              ? `上次使用 ${new Date(row.last * 1000).toLocaleString("zh-CN", { hour12: false })}`
              : "尚未使用"}
          </small>
          <code>
            {location.origin}/git/{row.scope.repository}.git
          </code>
          <div>
            <Button
              disabled={busy}
              onClick={() =>
                action(async () => {
                  await post("git", { op: "revoke", id: row.id });
                  await load();
                })
              }
            >
              撤销授权
            </Button>
          </div>
        </div>
      ))}
      {!!book?.history?.length && (
        <details>
          <summary>最近的签发与撤销记录</summary>
          {book.history.map(({ action, at, access }) => (
            <p key={action + access.id}>
              {new Date(at * 1000).toLocaleString("zh-CN")} ·{" "}
              {action === "granted" ? "签发" : "撤销"}
              {" · "}
              {access.tool} · {access.binding.login} · {access.scope.repository} ·{" "}
              {rights(access.scope)}
              {" · "}
              {access.identity.digest.slice(0, 12)}
            </p>
          ))}
        </details>
      )}
    </section>
  );
}
