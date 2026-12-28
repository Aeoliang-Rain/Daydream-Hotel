import { Button, Spinner } from "@fluentui/react-components";
import { useCallback, useEffect, useRef, useState } from "react";
import type { Account } from "../../../platform/sdk/src/client";
import { type Policy, PolicyView, type Receipt } from "./LegalView";
import { LoginTool } from "./LoginTool";
import { native, post, rpc, windowsClient } from "./connection";

type Method = "internal" | "external";
type Waiting = {
  loginAttempt?: string;
  mode: Method;
  link?: string;
  startedAt: number;
  ticketExpiresAt?: number;
  loginExpiresAt: number;
};

const DEFAULT_TICKET_TTL_MS = 180_000;

function parseDeadline(value: unknown, nowMs: number): number | undefined {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) return undefined;
  const ms = value < 1e12 ? value * 1000 : value;
  return ms > nowMs ? ms : undefined;
}

function loginErrorText(e: unknown): string {
  const code = e instanceof Error ? e.message : "";
  if (
    [
      "GATEWAY_UNAVAILABLE",
      "GATEWAY_TRANSPORT",
      "TUNNEL_DISABLED",
      "UPSTREAM_UNAVAILABLE",
    ].includes(code)
  )
    return "认证通道暂时不可用或隧道已中断，请确认酒店连接正常后重试。";
  if (["IDENTITY_TRANSPORT_UNAVAILABLE", "ISOLATED_LOGIN_REQUIRED"].includes(code))
    return "无法启动独立认证通道，请检查客户端版本或系统 WebView 后重试。";
  if (["LOGIN_EXPIRED", "REQUEST_TIMEOUT"].includes(code))
    return "认证票据已过期或请求超时，请点击下方按钮重新发起登录。";
  if (code === "LEGAL_REVIEW_STALE") return "酒店条款已更新，请重新核对最新条款后再登录。";
  if (code === "AUTH_METHOD_DISABLED") return "当前酒店已关闭此认证方式，请刷新后选择其他方式。";
  return "认证未能启动，请检查酒店连接、隧道状态和允许的认证方式后重试。";
}

export function methods(v: unknown): Method[] {
  if (!Array.isArray(v)) return [];
  return Array.from(new Set(v.filter((s): s is Method => s === "internal" || s === "external")));
}

export function LoginMethods({
  policy,
  available,
  onChange,
  reset,
  onCancelLogin,
}: {
  policy?: Policy | null;
  available: Method[];
  onChange: (a: Account) => void;
  reset: () => void;
  onCancelLogin?: () => Promise<void>;
}) {
  const [accepted, accept] = useState<Receipt>();
  const legal = policy && accepted?.issue === policy.digest ? accepted : undefined;
  const ready = !!legal || (!policy && import.meta.env.VITE_PRODUCT === "admin");
  const usable = native ? available : available.filter((m) => m !== "internal");
  const nativeOnly = !native && available.length > 0 && usable.length === 0;
  const [progress, set] = useState<Waiting>();
  const [lastMode, setLastMode] = useState<Method>();
  const [remainingSec, setRemainingSec] = useState<number>();
  const [ticketExpired, setTicketExpired] = useState(false);
  const [waitNote, setWaitNote] = useState("");
  const [checking, setChecking] = useState(false);
  const [busy, wait] = useState(false);
  const [pairing, select] = useState<string>();
  const [error, fail] = useState("");
  const manualCheckRef = useRef<AbortController | null>(null);
  const currentAttempt = useRef<string | undefined>(undefined);
  const terminal = useCallback((e: unknown) => {
    if (!(e instanceof Error)) return false;
    const message =
      e.message === "LOGIN_CANCELLED"
        ? "已取消本次确认，可以重新登录。"
        : e.message === "LOGIN_EXPIRED"
          ? "本次认证已超时，请重新登录。"
          : e.message === "LOGIN_SUPERSEDED"
            ? "本次认证已结束，请核对当前账号。"
            : "";
    if (!message) return false;
    set(undefined);
    setRemainingSec(undefined);
    setWaitNote("");
    fail(message);
    return true;
  }, []);
  const mountedRef = useRef(true);

  const abortManualCheck = useCallback(() => {
    manualCheckRef.current?.abort();
    manualCheckRef.current = null;
    if (mountedRef.current) setChecking(false);
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      manualCheckRef.current?.abort();
      manualCheckRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (!progress) abortManualCheck();
  }, [progress, abortManualCheck]);

  const cancelLogin = useCallback(
    async (nextError = ""): Promise<boolean> => {
      abortManualCheck();
      set(undefined);
      setRemainingSec(undefined);
      setTicketExpired(false);
      setWaitNote("");
      fail("");
      wait(true);
      try {
        if (native) {
          const res = await post("logout", {
            cancelPending: true,
            ...(currentAttempt.current && { loginAttempt: currentAttempt.current }),
          });
          if (onCancelLogin && !res?.cancelled) await onCancelLogin();
        } else {
          await post("logout");
          if (onCancelLogin) await onCancelLogin();
        }
        if (nextError) fail(nextError);
        return true;
      } catch (e) {
        if (e instanceof Error && e.message === "LOGIN_COMPLETED") {
          try {
            const me = await rpc<Account>("me", { loginAttempt: currentAttempt.current });
            if (mountedRef.current) onChange(me);
          } catch {
            fail("登录状态已变更，请返回账号列表核对。");
          }
          return false;
        }
        if (terminal(e)) return false;
        fail("暂时无法撤销本次请求或恢复酒店连接，请关闭认证窗口后点击重新连接。");
        return false;
      } finally {
        wait(false);
      }
    },
    [onCancelLogin, abortManualCheck, terminal, onChange],
  );

  const [closedAttempt, closed] = useState<string>();
  useEffect(() => {
    if (!native) return;
    function onEnd(event: Event) {
      if (event instanceof CustomEvent && typeof event.detail === "string") closed(event.detail);
    }
    window.addEventListener("hotel-login-ended", onEnd);
    return () => window.removeEventListener("hotel-login-ended", onEnd);
  }, []);
  useEffect(() => {
    if (closedAttempt && progress?.loginAttempt === closedAttempt) {
      closed(undefined);
      void cancelLogin("认证窗口已关闭，本次登录未完成。请核对连接后重试。");
    }
  }, [closedAttempt, progress, cancelLogin]);
  async function disconnect() {
    abortManualCheck();
    set(undefined);
    setRemainingSec(undefined);
    setTicketExpired(false);
    setWaitNote("");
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
    const deadline = progress.loginExpiresAt;
    const query = progress.loginAttempt ? { loginAttempt: progress.loginAttempt } : {};
    let timer: number;
    async function check() {
      try {
        const a = await rpc<Account>("me", query, active.signal);
        if (!active.signal.aborted) onChange(a);
      } catch (e) {
        if (active.signal.aborted || terminal(e)) return;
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
          void cancelLogin("本次认证已超时，请点击下方按钮重新发起登录。");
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
  }, [progress, onChange, cancelLogin, terminal]);

  useEffect(() => {
    if (!progress) {
      setRemainingSec(undefined);
      setTicketExpired(false);
      return;
    }
    const target = progress.ticketExpiresAt ?? progress.loginExpiresAt;
    let expired = false;
    const update = () => {
      const nowMs = Date.now();
      const loginRem = Math.max(0, Math.ceil((progress.loginExpiresAt - nowMs) / 1000));
      const primaryRem = Math.max(0, Math.ceil((target - nowMs) / 1000));
      setRemainingSec(primaryRem);
      setTicketExpired(progress.ticketExpiresAt !== undefined && primaryRem === 0 && loginRem > 0);
      if (loginRem === 0 && !expired) {
        expired = true;
        void cancelLogin("本次认证已超时，请点击下方按钮重新发起登录。");
      }
    };
    update();
    const tick = window.setInterval(update, 1000);
    return () => window.clearInterval(tick);
  }, [progress, cancelLogin]);

  async function begin(mode: Method) {
    if (busy || !ready) return;
    fail("");
    setWaitNote("");
    setTicketExpired(false);
    setLastMode(mode);
    wait(true);
    select(undefined);
    currentAttempt.current = undefined;
    try {
      const response = await post(native ? "login" : `login?mode=${mode}`, {
        mode,
        pairing,
        legal,
      });
      currentAttempt.current =
        typeof response.loginAttempt === "string" ? response.loginAttempt : undefined;
      if (response.mode !== mode) throw Error("METHOD");
      const nowMs = Date.now();
      const ticketExpiresAt = parseDeadline(response.ticketExpiresAt, nowMs);
      const fallbackExpires = parseDeadline(response.expires, nowMs);
      const loginExpiresAt =
        parseDeadline(response.loginExpiresAt, nowMs) ??
        fallbackExpires ??
        (ticketExpiresAt
          ? Math.max(ticketExpiresAt, nowMs + DEFAULT_TICKET_TTL_MS)
          : nowMs + DEFAULT_TICKET_TTL_MS);
      if (response.opened && native) {
        set({
          mode,
          link:
            typeof response.authorize === "string" && response.authorize.startsWith("https://")
              ? response.authorize
              : undefined,
          loginAttempt: currentAttempt.current,
          startedAt: nowMs,
          ticketExpiresAt,
          loginExpiresAt,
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
      set({
        mode,
        link: url.href,
        loginAttempt: currentAttempt.current,
        startedAt: nowMs,
        ticketExpiresAt,
        loginExpiresAt,
      });
    } catch (e) {
      if (native) {
        const res = await post("logout", {
          cancelPending: true,
          ...(currentAttempt.current && { loginAttempt: currentAttempt.current }),
        }).catch(() => null);
        if (onCancelLogin && !res?.cancelled) await onCancelLogin().catch(() => {});
      } else {
        await post("logout").catch(() => {});
        if (onCancelLogin) await onCancelLogin().catch(() => {});
      }
      fail(loginErrorText(e));
    } finally {
      wait(false);
    }
  }

  async function retryLogin(mode: Method) {
    if (busy) return;
    if (progress) {
      const ok = await cancelLogin();
      if (!ok) return;
    }
    await begin(mode);
  }

  if (progress) {
    const isInternal = progress.mode === "internal";
    return (
      <div className="stack">
        <output>
          {isInternal ? "请在独立认证窗口完成登录。" : "请在系统浏览器内完成登录。"}
          {remainingSec !== undefined && !ticketExpired ? `（剩余约 ${remainingSec} 秒）` : ""}
        </output>
        {ticketExpired && (
          <div className="stack panel" role="alert">
            <p>初始认证票据已过期。若认证窗口未打开或提示隧道连接失败，请重新发起登录。</p>
            <div>
              <Button
                appearance="primary"
                disabled={busy}
                onClick={() => void retryLogin(progress.mode)}
              >
                重新发起登录
              </Button>
            </div>
          </div>
        )}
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
              abortManualCheck();
              const controller = new AbortController();
              manualCheckRef.current = controller;
              setChecking(true);
              setWaitNote("");
              try {
                const me = await rpc<Account>(
                  "me",
                  progress.loginAttempt ? { loginAttempt: progress.loginAttempt } : {},
                  controller.signal,
                );
                if (controller.signal.aborted || !mountedRef.current) return;
                if (me?.id) {
                  set(undefined);
                  onChange(me);
                } else {
                  setWaitNote("尚未收到登录结果，请先在认证窗口完成确认。");
                }
              } catch (e) {
                if (controller.signal.aborted || !mountedRef.current || terminal(e)) return;
                setWaitNote("尚未完成认证或暂无法核验，请稍后重试。");
              } finally {
                if (manualCheckRef.current === controller) {
                  manualCheckRef.current = null;
                  if (mountedRef.current) setChecking(false);
                }
              }
            }}
          >
            {isInternal ? "重新核验登录状态" : "已在浏览器确认？点此核验状态"}
          </Button>
          <Button disabled={busy} onClick={() => void cancelLogin()}>
            取消登录
          </Button>
        </div>
        <p>
          {isInternal
            ? "请在独立认证窗口核对酒店地址并完成确认；如窗口已关闭或认证中断，可取消后重试。"
            : "核对浏览器中的酒店地址。外置认证失败不会自动降级为内置界面。"}
        </p>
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
          confirmedAction={
            legal && (
              <Button
                appearance="transparent"
                size="small"
                className="legalRevokeLink"
                disabled={busy}
                onClick={() => accept(undefined)}
              >
                取消接受，暂不登录
              </Button>
            )
          }
          review={accept}
        />
      ) : ready ? (
        <output>酒店尚未发布条款，仅管理员可以登录配置。</output>
      ) : (
        <output className="stack panel legalPendingCard">
          <strong>酒店暂未开放</strong>
          <p>请联系管理员发布酒店使用条款，然后重新连接。</p>
        </output>
      )}
      {!available.length && <p role="alert">酒店没有提供此设备可用的认证方式。</p>}
      {nativeOnly && <p role="alert">此酒店当前仅支持原生客户端登录。</p>}
      {ready &&
        windowsClient &&
        usable.length > 0 &&
        import.meta.env.VITE_PRODUCT === "traveler" && (
          <LoginTool pairing={pairing} select={select} busy={busy} />
        )}
      {(policy || ready) &&
        usable.map((m, i) => (
          <Button
            key={m}
            disabled={!ready || busy}
            size="large"
            appearance={i === 0 ? "primary" : "secondary"}
            onClick={() => void begin(m)}
          >
            {m === "internal" ? "内置认证" : "外部认证"}
          </Button>
        ))}
      {busy && <Spinner label="正在请求登录" />}
      {error && (
        <div className="stack">
          <p role="alert">{error}</p>
          {lastMode && ready && usable.includes(lastMode) && (
            <Button appearance="primary" disabled={busy} onClick={() => void begin(lastMode)}>
              重新发起登录
            </Button>
          )}
        </div>
      )}
      {(native || error || !usable.length || !ready) && (
        <Button disabled={busy} onClick={() => void disconnect()}>
          重新连接
        </Button>
      )}
    </div>
  );
}
