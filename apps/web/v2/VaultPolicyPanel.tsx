import { Button, Field, Input, Select, makeStyles } from "@fluentui/react-components";
import { useState } from "react";
import type { VerificationRule } from "../../../platform/sdk/src/program";
import { rpc } from "./connection";

const useStyles = makeStyles({
  controls: {
    "& .fui-Input": {
      minHeight: "36px",
      maxWidth: "360px",
    },
    "& .fui-Input__input": {
      minHeight: "32px",
    },
    "& .fui-Select": {
      maxWidth: "360px",
    },
    "& .fui-Select__select": {
      minHeight: "36px",
    },
    "& .fui-Button": {
      minHeight: "36px",
      minWidth: "32px",
    },
  },
});

type Snapshot = { rule: VerificationRule; revision?: number };
export function VaultPolicyPanel({ product }: { product: "traveler" | "studio" | "admin" }) {
  const styles = useStyles();
  const local = product === "traveler";
  const readonly = product === "studio";
  const [busy, wait] = useState(false);
  const [current, show] = useState<Snapshot>();
  const [each, setEach] = useState(false);
  const [idle, setIdle] = useState("300");
  const [max, setMax] = useState("");
  const [status, report] = useState("");
  const valid = (s: string, n: number) => /^[1-9][0-9]*$/.test(s) && Number(s) <= n;
  const invalid = !each && (!valid(idle, 300) || (max !== "" && !valid(max, 86400)));
  async function update(action: "read" | "save" | "lock") {
    if (busy) return;
    wait(true);
    report("");
    try {
      if (action === "lock") {
        await rpc("lockVault");
        report("本账号的加强保护区已锁定。");
        return;
      }
      if (action === "save" && (readonly || !current || invalid)) return;
      const rule: VerificationRule = each
        ? { mode: "each" }
        : { mode: "timed", idleSeconds: Number(idle), ...(max ? { maxSeconds: Number(max) } : {}) };
      const data =
        action === "read"
          ? await rpc<Snapshot>(local ? "localVault" : "vaultPolicy")
          : local
            ? await rpc<Snapshot>("setLocalVault", rule)
            : await rpc<Snapshot>("setVaultPolicy", { policy: rule, revision: current?.revision });
      show(data);
      setEach(data.rule.mode === "each");
      setIdle(String(data.rule.mode === "timed" ? (data.rule.idleSeconds ?? 300) : 300));
      setMax(String(data.rule.mode === "timed" ? (data.rule.maxSeconds ?? "") : ""));
      if (action === "save") report(local ? "已保存并重新锁定。" : "酒店验证规则已更新。");
    } catch (error) {
      const code = error instanceof Error ? error.message : "";
      if (action === "read") show(undefined);
      report(
        code === "REAUTH_REQUIRED"
          ? "请重新登录后台，在两分钟内保存。"
          : code === "STALE_VAULT_POLICY"
            ? "规则已变更，请重新读取。"
            : code === "VAULT_UNAVAILABLE"
              ? "本机无法使用加强保护区，请检查系统身份验证和账号的数据保留设置。"
              : code === "VAULT_LOCKED"
                ? "未通过本机身份验证，设置保持不变。"
                : "未能完成操作，请检查登录状态后重试。",
      );
    } finally {
      wait(false);
    }
  }
  return (
    <section className={`stack ${styles.controls}`} aria-label="本机加密仓的加强保护区">
      <h3>本机加密仓 · 加强保护区</h3>
      <p>
        {local
          ? "更改本机规则需要系统身份验证。"
          : readonly
            ? "在梦境的加密数据库声明中设置验证方式。"
            : "规则约束本酒店的梦境，管理员无法通过设置读取旅者数据。"}
        酒店、梦境和旅者的规则中，最严格的一项生效。
      </p>
      <div className="row">
        {local && (
          <Button disabled={busy} onClick={() => void update("lock")}>
            立即锁定
          </Button>
        )}
        <Button disabled={busy} onClick={() => void update("read")}>
          {local ? "查看本机规则" : "查看酒店规则"}
        </Button>
      </div>
      {current && (
        <>
          <Field label="访问时验证身份">
            <Select
              disabled={busy || readonly}
              value={each ? "each" : "timed"}
              onChange={(e) => setEach(e.target.value === "each")}
            >
              <option value="each">每次验证</option>
              <option value="timed">限时解锁</option>
            </Select>
          </Field>
          {!each && (
            <div className="row">
              <Field label="闲置锁定（秒）" hint="1 至 300，默认 300">
                <Input
                  type="number"
                  min={1}
                  max={300}
                  disabled={busy || readonly}
                  value={idle}
                  onChange={(_, d) => setIdle(d.value)}
                />
              </Field>
              <Field label="最长解锁时间（秒）" hint="1 至 86400，留空表示不额外限制">
                <Input
                  type="number"
                  min={1}
                  max={86400}
                  disabled={busy || readonly}
                  value={max}
                  onChange={(_, d) => setMax(d.value)}
                />
              </Field>
            </div>
          )}
          {!readonly && (
            <div className="row">
              <Button
                appearance="primary"
                disabled={busy || invalid}
                onClick={() => void update("save")}
              >
                {local ? "验证并保存" : "保存酒店规则"}
              </Button>
            </div>
          )}
        </>
      )}
      <output>{status}</output>
    </section>
  );
}
