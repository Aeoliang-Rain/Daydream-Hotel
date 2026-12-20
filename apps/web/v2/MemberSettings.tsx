import { Button, Checkbox, Field, Input, Select } from "@fluentui/react-components";
import { useState } from "react";
import { rpc } from "./connection";

type Status = {
  joined: boolean;
  member: string | null;
  revision: number | null;
  digest: string;
  name: string;
  nickname: boolean;
  avatar: string | null;
  outstanding: boolean;
  code: string | null;
};
export function MemberSettings({ dream }: { dream: string }) {
  const [state, show] = useState<Status>();
  const [busy, wait] = useState(false);
  const [name, display] = useState(false);
  const [avatar, choose] = useState("");
  const [message, tell] = useState("");
  async function run(op: string, params: object = {}) {
    if (busy) return;
    wait(true);
    tell("");
    try {
      const next = await rpc<Status>("memberSettings", { dream, change: { op, ...params } });
      show(next);
      display(next.nickname);
      choose(next.avatar ?? "");
      if (op === "share") tell("已更新公开资料。");
      if (op === "withdraw") tell("已停止公开资料。");
      if (op === "cancel") tell("已取消选人码。");
    } catch {
      show(undefined);
      tell("操作未确认，请重新读取状态并检查权限。");
    } finally {
      wait(false);
    }
  }
  return (
    <details
      className="shelfInfo"
      onToggle={(e) => {
        if (e.currentTarget.open) void run("status");
        else show(undefined);
      }}
    >
      <summary>梦境身份与选人码</summary>
      <div className="stack">
        {state?.joined && (
          <>
            <p>
              我的梦境内编号 · <span style={{ overflowWrap: "anywhere" }}>{state.member}</span>
            </p>
            <small>
              只向此版本的梦境和获准查看的成员公开你勾选的资料。更新版本后须重新授权。撤回不能收回对方已保存的内容。
            </small>
            <Checkbox
              checked={name}
              onChange={(_, d) => display(!!d.checked)}
              label={`公开昵称「${state.name}」`}
            />
            <Field label="在这个梦境使用的头像">
              <Select value={avatar} onChange={(_, d) => choose(d.value)}>
                <option value="">不公开头像</option>
                <option value="whale">云鲸</option>
                <option value="moon">月亮</option>
                <option value="train">夜车</option>
                <option value="star">星星</option>
              </Select>
            </Field>
            <div className="row">
              <Button
                disabled={busy || (!name && !avatar)}
                onClick={() =>
                  void run("share", {
                    nickname: name,
                    name: name ? state.name : undefined,
                    avatar: avatar || null,
                    digest: state.digest,
                    revision: state.revision,
                  })
                }
              >
                授权所选资料
              </Button>
              <Button disabled={busy} onClick={() => void run("withdraw")}>
                撤回全部资料授权
              </Button>
            </div>
          </>
        )}
        {state && (
          <>
            <p>
              将一次性选人码私下交给信任的旅者。对方可在这个梦境中选中你的专属编号，无法凭码读取昵称或头像。即使尚未加入也可以使用。
            </p>
            <small>十分钟内有效，仅能使用一次。重新生成会立即停用旧码。</small>
            {state.code && (
              <Field label="选人码">
                <Input readOnly value={state.code} onFocus={(e) => e.target.select()} />
              </Field>
            )}
            <div className="row">
              <Button disabled={busy} onClick={() => void run("issue")}>
                {state.outstanding ? "重新生成选人码" : "生成选人码"}
              </Button>
              {state.outstanding && (
                <Button disabled={busy} onClick={() => void run("cancel")}>
                  取消选人码
                </Button>
              )}
            </div>
          </>
        )}
        {!state && !busy && <Button onClick={() => void run("status")}>重新读取</Button>}
        {message && <output>{message}</output>}
      </div>
    </details>
  );
}
