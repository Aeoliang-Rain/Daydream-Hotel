import { useCallback, useEffect, useRef, useState } from "react";
import {
  type CloudManagePrompt,
  type CloudPrompt,
  checkManagePrompt,
} from "../../../platform/sdk/src/privacy";
import { native, rpc } from "./connection";

export type CloudManageTask = {
  id: string;
  url?: string;
  mode: "external" | "internal";
  expires?: number;
  popupBlocked?: boolean;
};

// A prompt URL is only a locator. Approval still requires the independent
// identity session. Never offer a normal tab as a fallback for a container.
export async function presentApproval(
  kind: "manage" | "privacy",
  reply: CloudManagePrompt | CloudPrompt,
  signal?: AbortSignal,
): Promise<CloudManageTask> {
  signal?.throwIfAborted();
  const { id, mode, expires, url } = reply;
  if (
    reply.state !== "pending" ||
    (mode !== "external" && mode !== "internal") ||
    !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(id) ||
    !Number.isSafeInteger(expires) ||
    expires <= Date.now() / 1000
  )
    throw Error("PRIVACY_LOGIN_REQUIRED");
  const task = { id, mode, expires };
  if (native && mode === "internal") {
    if (url !== undefined) throw Error("PRIVACY_LOGIN_REQUIRED");
    return task;
  }
  if (typeof url !== "string") throw Error("PRIVACY_LOGIN_REQUIRED");
  const target = new URL(url);
  if (target.protocol !== "https:" || url !== `${target.origin}/_ddh/${kind}/${id}`)
    throw Error("PRIVACY_LOGIN_REQUIRED");
  let popupBlocked = false;
  if (!native) {
    const r = await fetch("./client/info", {
      signal,
      redirect: "error",
      credentials: "same-origin",
      cache: "no-store",
    });
    if (!r.ok) throw Error("PRIVACY_LOGIN_REQUIRED");
    const info = await r.json();
    signal?.throwIfAborted();
    if (info.approvalOrigin !== target.origin || expires <= Date.now() / 1000)
      throw Error("PRIVACY_LOGIN_REQUIRED");
    if (target.origin === location.origin) {
      if (info.webIsolation !== "firefox-container") throw Error("PRIVACY_LOGIN_REQUIRED");
      const login = await import("./web-login");
      signal?.throwIfAborted();
      await login.openIsolatedPrompt(target);
      return task;
    }
    if (info.webIsolation !== "separate-origin" || target.hostname === location.hostname)
      throw Error("PRIVACY_LOGIN_REQUIRED");
    // With noopener the browser may return null even after a successful open.
    try {
      window.open(target.href, "_blank", "noopener,noreferrer");
    } catch {
      popupBlocked = true;
    }
  }
  return { ...task, url, popupBlocked };
}

export function presentCloudManage(reply: CloudManagePrompt, signal?: AbortSignal) {
  return presentApproval("manage", reply, signal);
}

type Kind = "device" | "recovery" | "payment" | "outboundSend";

/** The client only waits for a decision. The hotel consumes the matching
 * single-use decision, in the transaction performing the requested action. */
export function usePersonalConfirmation() {
  const [task, setTask] = useState<CloudManageTask>();
  const active = useRef<AbortController | undefined>(undefined);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    const stop = () => active.current?.abort();
    window.addEventListener("ddh-session-ended", stop);
    return () => {
      mounted.current = false;
      window.removeEventListener("ddh-session-ended", stop);
      stop();
    };
  }, []);
  const confirm = useCallback(
    async (
      kind: Kind,
      request: string,
      propose: () => Promise<CloudManagePrompt>,
      current: () => boolean = () => true,
    ) => {
      if (!mounted.current || active.current || !current()) throw Error("STALE");
      const ctrl = new AbortController();
      active.current = ctrl;
      try {
        const reply = await propose();
        if (!current()) throw Error("STALE");
        const task = await presentCloudManage(reply, ctrl.signal);
        ctrl.signal.throwIfAborted();
        setTask(task);
        const end = Date.now() + 95_000;
        while (Date.now() < end) {
          ctrl.signal.throwIfAborted();
          if (!current()) throw Error("STALE");
          const result = await checkManagePrompt(rpc, task.id);
          ctrl.signal.throwIfAborted();
          if (!current()) throw Error("STALE");
          if (
            result.state === "completed" &&
            result.actionTaken?.confirmed === kind &&
            result.actionTaken.request === request
          )
            return;
          if (result.state !== "pending") throw Error("PERSONAL_CONFIRMATION_CANCELLED");
          await new Promise((resolve) => window.setTimeout(resolve, 1000));
        }
        throw Error("PERSONAL_CONFIRMATION_CANCELLED");
      } finally {
        active.current = undefined;
        if (mounted.current) setTask(undefined);
      }
    },
    [],
  );
  const prompt = task && (
    <output aria-label="等待本人确认">
      请在酒店独立确认页核对详情，只有本次提交有效。
      {task.url && (
        <a href={task.url} target="_blank" rel="noopener noreferrer" referrerPolicy="no-referrer">
          重新打开确认页
        </a>
      )}
    </output>
  );
  return { confirm, prompt };
}
