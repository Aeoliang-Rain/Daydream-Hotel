import { Button, Spinner } from "@fluentui/react-components";
import { useEffect, useState } from "react";
import type { Account } from "../../../platform/sdk/src/client";
import { type Policy, PolicyView, type Receipt } from "./LegalView";
import { LoginTool } from "./LoginTool";
import { native, post, rpc, windowsClient } from "./connection";

type Method = "internal" | "external";
export function methods(v: unknown): Method[] {
  if (!Array.isArray(v)) return [];
  return Array.from(new Set(v.filter((s): s is Method => s === "internal" || s === "external")));
}
export function LoginMethods({
  policy,
  available,
  onChange,
  reset,
}: {
  policy?: Policy;
  available: Method[];
  onChange: (a: Account) => void;
  reset: () => void;
}) {
  const [accepted, accept] = useState<Receipt>();
  const legal = policy && accepted?.issue === policy.digest ? accepted : undefined;
  const ready = !!legal || (!policy && import.meta.env.VITE_PRODUCT === "admin");
  const [progress, set] = useState<{ mode: Method; link?: string; startedAt?: number }>();
  const [remainingSec, setRemainingSec] = useState<number>();
  const [waitNote, setWaitNote] = useState("");
  const [checking, setChecking] = useState(false);
  const [busy, wait] = useState(false);
  const [pairing, select] = useState<string>();
  const [error, fail] = useState("");
  async function cancel() {
    set(undefined);
    wait(true);
    try {
      await post("logout");
    } catch {
      fail("暂时无法撤销本次请求，请关闭认证窗口并等待登录请求过期。");
      return;
    } finally {
      wait(false);
    }
    reset();
  }
  useEffect(() => {
    if (!progress) return;
    const active = new AbortController();
    const deadline = Date.now() + 300000;
    let timer: number;
    async function check() {
      try {
        const a = await rpc<Account>("me", {}, active.signal);
        if (!active.signal.aborted) onChange(a);
      } catch (e) {
        if (active.signal.aborted) return;
        if (
          e instanceof Error &&
          ["ACCOUNT_CHANGED", "ACCOUNT_OPEN", "PROFILES_UNAVAILABLE", "PROFILE_LIMIT"].includes(
            e.message,
          )
        ) {
          set(undefined);
          fail(
            e.message === "ACCOUNT_CHANGED"
              ? "登录的旅者与所选账号不一致。本次登录已停止。"
              : e.message === "ACCOUNT_OPEN"
                ? "这个账号已在其他窗口打开。"
                : "账号无法保存，请检查本机空间及账号数量。",
          );
          return;
        }
        if (Date.now() >= deadline) {
          set(undefined);
          await post("logout").catch(() => {});
          fail("本次认证已超时，请重新连接。");
          return;
        }
        timer = window.setTimeout(check, 1800);
      }
    }
    void check();
    return () => {
      active.abort();
      clearTimeout(timer);
    };
  }, [progress, onChange]);
  useEffect(() => {
    const startedAt = progress?.startedAt;
    if (!startedAt) {
      setRemainingSec(undefined);
      return;
    }
    const update = () =>
      setRemainingSec(Math.max(0, 300 - Math.floor((Date.now() - startedAt) / 1000)));
    update();
    const tick = window.setInterval(update, 1000);
    return () => window.clearInterval(tick);
  }, [progress?.startedAt]);
  async function begin(mode: Method) {
    if (busy || !ready) return;
    fail("");
    wait(true);
    select(undefined);
    try {
      const response = await post(native ? "login" : `login?mode=${mode}`, {
        mode,
        pairing,
        legal,
      });
      if (response.mode !== mode) throw Error("METHOD");
      if (response.opened && native) {
        set({
          mode,
          link:
            typeof response.authorize === "string" && response.authorize.startsWith("https://")
              ? response.authorize
              : undefined,
          startedAt: Date.now(),
        });
        return;
      }
      const url = new URL(response.authorize);
      if (url.protocol !== "https:" && !(import.meta.env.DEV && url.hostname === "127.0.0.1"))
        throw Error("ORIGIN");
      if (!native && mode === "external") {
        location.assign(url.href);
        return;
      }
      if (mode === "internal" && !/^\/_ddh\/start\/[a-zA-Z0-9_-]{43}$/.test(url.pathname))
        throw Error("AUTH");
      if (native && mode === "internal") throw Error("NATIVE_AUTH_REQUIRED");
      set({ mode, link: url.href, startedAt: Date.now() });
    } catch {
      await post("logout").catch(() => {});
      fail("认证未能启动，请检查酒店连接和允许的认证方式。");
    } finally {
      wait(false);
    }
  }
  if (progress) {
    return (
      <div className="stack">
        <output>
          {progress.mode === "internal"
            ? "请在隔离的认证窗口内完成登录。"
            : "请在系统浏览器内完成登录。"}
          {remainingSec !== undefined ? `（剩余约 ${remainingSec} 秒）` : ""}
        </output>
        <div className="row">
          {progress.link && (
            <>
              <a href={progress.link} target="_blank" rel="noreferrer noopener">
                重新打开确认链接
              </a>
              <Button
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(progress.link ?? "");
                    setWaitNote("已复制确认链接。");
                  } catch {
                    setWaitNote("无法自动复制，请长按或手动打开确认链接。");
                  }
                }}
              >
                复制确认链接
              </Button>
            </>
          )}
          <Button
            disabled={checking}
            onClick={async () => {
              setChecking(true);
              setWaitNote("");
              try {
                const me = (await rpc("me")) as Account;
                if (me?.id) {
                  set(undefined);
                  onChange(me);
                } else {
                  setWaitNote("尚未收到登录结果，请先在认证页完成确认。");
                }
              } catch {
                setWaitNote("尚未完成认证或暂无法核验，请稍后重试。");
              } finally {
                setChecking(false);
              }
            }}
          >
            已在浏览器确认？点此核验状态
          </Button>
          <Button onClick={cancel}>取消登录</Button>
        </div>
        <p>核对窗口中的酒店地址。外置认证失败不会自动降级为内置界面。</p>
        {waitNote && <output>{waitNote}</output>}
      </div>
    );
  }
  return (
    <div className="stack">
      {policy ? (
        <PolicyView
          key={policy.digest}
          policy={policy}
          busy={busy}
          confirmed={!!legal}
          review={accept}
        />
      ) : (
        <output>
          {ready
            ? "酒店尚未发布条款，仅管理员可以登录配置。"
            : "酒店尚未发布条款，目前无法注册或登录。"}
        </output>
      )}
      {legal && (
        <Button disabled={busy} onClick={() => accept(undefined)}>
          取消接受，暂不登录
        </Button>
      )}
      {!available.length && <p role="alert">酒店没有提供此设备可用的认证方式。</p>}
      {ready &&
        windowsClient &&
        available.length > 0 &&
        import.meta.env.VITE_PRODUCT === "traveler" && (
          <LoginTool pairing={pairing} select={select} busy={busy} />
        )}
      {available.map((m, i) => (
        <Button
          key={m}
          disabled={!ready || busy || !!error}
          size="large"
          appearance={i === 0 ? "primary" : "secondary"}
          onClick={() => begin(m)}
        >
          {m === "internal" ? "内置认证" : "外部认证"}
        </Button>
      ))}
      {busy && <Spinner label="正在请求登录" />}
      {error && <p role="alert">{error}</p>}
      {(native || error || !available.length || !ready) && (
        <Button disabled={busy} onClick={cancel}>
          重新连接
        </Button>
      )}
    </div>
  );
}
