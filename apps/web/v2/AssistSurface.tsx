import {
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
} from "@fluentui/react-components";
import { useEffect, useRef, useState } from "react";
import type { Account } from "../../../platform/sdk/src/client";
import { type Task, ensure, tasks, validate } from "./AssistProtocol";
import { foreground, viewSession } from "./AssistVisual";
import { post, windowsClient } from "./connection";
import "./AssistSurface.css";
import { microphoneHandoff } from "./AssistMicrophone";
import { startVisiblePoll } from "./useVisiblePoll";

type Props = {
  account: Account;
  open: (task: Task, check: () => Promise<void>) => Promise<void>;
  target: (task: Task) => string | undefined;
};
type Message = { caller: string; title: string; kind: Task["kind"] };
type Question = { value: string; answer: (ok: boolean) => void };
export function AssistSurface(props: Props) {
  const { account } = props;
  const enabled =
    windowsClient && account.product === "traveler" && !account.disconnected && !!account.context;
  const [notice, show] = useState<Message>();
  const [question, ask] = useState<Question>();
  const [paused, pause] = useState<boolean>();
  const [warning, warn] = useState("");
  const [busy, wait] = useState(false);
  const actions = useRef(props);
  actions.current = props;
  const stop = useRef<() => void>(() => {});
  useEffect(() => {
    if (!enabled || !account.context) return;
    const abort = new AbortController();
    const deadline = window.setTimeout(() => abort.abort(), 5000);
    let live = true;
    void post("automation", { op: "list" }, abort.signal, account.context)
      .then((v) => {
        ensure(typeof v?.viewsPaused === "boolean");
        if (live) pause(v.viewsPaused);
      })
      .catch(() => {
        if (live) warn("未核实界面操作状态，已停止接收。");
      })
      .finally(() => window.clearTimeout(deadline));
    return () => {
      live = false;
      abort.abort();
      window.clearTimeout(deadline);
      pause(undefined);
      warn("");
    };
  }, [enabled, account.context]);
  async function toggle() {
    if (busy || !account.context) return;
    const stopping = paused !== true || !!warning;
    if (stopping) stop.current();
    wait(true);
    const abort = new AbortController();
    const deadline = window.setTimeout(() => abort.abort(), 5000);
    try {
      const r = await post(
        "automation",
        { op: stopping ? "pauseViews" : "resumeViews" },
        abort.signal,
        account.context,
      );
      ensure(r?.ok === true);
      if (actions.current.account.context === account.context) {
        pause(stopping);
        warn("");
      }
    } catch {
      if (actions.current.account.context === account.context) {
        pause(true);
        warn("未能确认服务状态，已停止接收。请重试暂停。");
      }
    } finally {
      window.clearTimeout(deadline);
      wait(false);
    }
  }
  useEffect(() => {
    if (!enabled || paused !== false || !account.context || !account.instance) return;
    let active = true;
    const session = viewSession();
    let current: AbortController | undefined;
    let dismiss: number | undefined;
    let close: ((result: boolean) => void) | undefined;
    function interrupt() {
      session.invalidate();
      close?.(false);
      current?.abort();
    }
    const input = (e: Event) => {
      if (e.target instanceof Element && e.target.closest("[data-assist-question]")) return;
      interrupt();
    };
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape" && current) {
        interrupt();
        return;
      }
      input(e);
    };
    async function poll(signal: AbortSignal) {
      if (!active || signal.aborted) return false;
      const abort = new AbortController();
      current = abort;
      const take = new AbortController();
      const stopPoll = () => {
        take.abort();
        abort.abort();
      };
      signal.addEventListener("abort", stopPoll, { once: true });
      let deadline = window.setTimeout(() => take.abort(), 5000);
      let task: Task | undefined;
      let result: unknown = null;
      const guard = async () => {
        ensure(active && task && !abort.signal.aborted && foreground());
        const v = await post(
          "automation",
          { op: "validateView", id: task.id },
          abort.signal,
          account.context,
        );
        ensure(v?.valid === true && active && !abort.signal.aborted && foreground());
        ensure(task.kind === "open" || actions.current.target(task));
      };
      const consent = (value: string) =>
        new Promise<boolean>((resolve) => {
          function answer(ok: boolean) {
            if (close !== answer) return;
            close = undefined;
            abort.signal.removeEventListener("abort", cancel);
            ask(undefined);
            // Fluent keeps the modal and its focus trap for its exit animation.
            // Recheck both the trusted dialog and original target before applying.
            const until = Date.now() + 750;
            function afterExit() {
              if (!ok || !active || abort.signal.aborted) return resolve(false);
              if (foreground() && !document.querySelector("[data-assist-question]"))
                return resolve(true);
              if (Date.now() >= until) return resolve(false);
              window.setTimeout(afterExit, 30);
            }
            window.setTimeout(afterExit, 30);
          }
          const cancel = () => answer(false);
          close = answer;
          abort.signal.addEventListener("abort", cancel, { once: true });
          ask({ value, answer });
        });
      try {
        if (!foreground()) return 900;
        // A user event invalidates the result. Still collect a leased task
        // and explicitly reject it so the tool need not wait for expiry.
        const received = await post("automation", { op: "takeView" }, take.signal, account.context);
        task = received?.task;
        if (!task) return 900;
        validate(task, account.id);
        ensure(active && foreground() && !abort.signal.aborted);
        window.clearTimeout(deadline);
        deadline = window.setTimeout(
          () => abort.abort(),
          Math.min(29000, task.expires * 1000 - Date.now()),
        );
        const title = actions.current.target(task);
        ensure(title || task.kind === "open");
        window.clearTimeout(dismiss);
        show({ caller: task.caller, title: title ?? task.dream, kind: task.kind });
        if (task.kind === "requestMicrophone") session.invalidate();
        // A host dialog may settle after the workspace has gone away. Complete
        // the lease now and let the existing guards discard any late result.
        const interrupted = new Promise<null>((resolve) => {
          abort.signal.addEventListener("abort", () => resolve(null), { once: true });
        });
        const work =
          task.kind === "requestMicrophone"
            ? microphoneHandoff(task, guard, consent)
            : session.run(task, account.id, guard, actions.current.open, consent);
        result = await Promise.race([work, interrupted]);
        await guard();
      } catch {
        result = null;
        if (task) session.invalidate();
      } finally {
        window.clearTimeout(deadline);
        signal.removeEventListener("abort", stopPoll);
        if (task?.id) {
          const denied =
            !active ||
            signal.aborted ||
            result === null ||
            abort.signal.aborted ||
            !foreground() ||
            Date.now() >= task.expires * 1000;
          const reply = new AbortController();
          const limit = window.setTimeout(() => reply.abort(), 2000);
          try {
            const r = await post(
              "automation",
              {
                op: "answerView",
                id: task.id,
                status: denied ? "denied" : "ok",
                value: denied ? null : result,
              },
              reply.signal,
              account.context,
            );
            if (denied || r?.ok !== true) session.invalidate();
          } catch {
            session.invalidate();
          } finally {
            window.clearTimeout(limit);
          }
          if (active) dismiss = window.setTimeout(() => show(undefined), 6000);
        }
        current = undefined;
      }
      return active ? (task ? 250 : 900) : false;
    }
    window.addEventListener("blur", interrupt);
    window.addEventListener("resize", interrupt);
    document.addEventListener("visibilitychange", interrupt);
    document.addEventListener("pointerdown", input, true);
    document.addEventListener("keydown", key, true);
    document.addEventListener("input", input, true);
    document.addEventListener("scroll", input, true);
    const poller = startVisiblePoll(poll, { intervalMs: 900, immediate: true });
    stop.current = () => {
      active = false;
      poller.stop();
      interrupt();
      pause(true);
    };
    return () => {
      active = false;
      poller.stop();
      interrupt();
      window.clearTimeout(dismiss);
      window.removeEventListener("blur", interrupt);
      window.removeEventListener("resize", interrupt);
      document.removeEventListener("visibilitychange", interrupt);
      document.removeEventListener("pointerdown", input, true);
      document.removeEventListener("keydown", key, true);
      document.removeEventListener("input", input, true);
      document.removeEventListener("scroll", input, true);
      show(undefined);
    };
  }, [enabled, account.id, account.context, account.instance, paused]);
  if (!enabled || (!notice && !paused && !busy && !warning)) return null;
  return (
    <>
      <aside className="assistIndicator" aria-label="自动化状态">
        <output>
          {warning ||
            (busy
              ? "正在更新界面操作状态…"
              : paused
                ? "界面操作已暂停。已授权的后台动作仍可运行。"
                : notice && (
                    <>
                      <bdi>{notice.caller}</bdi> · {tasks[notice.kind]} · <bdi>{notice.title}</bdi>
                      {notice.kind === "requestMicrophone" && " · 只检查系统状态，不会开启麦克风。"}
                    </>
                  ))}
        </output>
        <Button size="small" disabled={busy} onClick={() => void toggle()}>
          {warning ? "重试暂停" : paused ? "恢复界面操作" : "暂停界面操作"}
        </Button>
      </aside>
      <Dialog
        open={!!question}
        modalType="alert"
        inertTrapFocus
        onOpenChange={(_, v) => {
          if (!v.open) question?.answer(false);
        }}
      >
        <DialogSurface data-assist-question="">
          {question && (
            <DialogBody>
              <DialogTitle>
                {notice?.kind === "requestMicrophone"
                  ? "接收这次录音请求？"
                  : notice?.kind === "open"
                    ? "打开指定页面？"
                    : "允许填入这个草稿？"}
              </DialogTitle>
              <DialogContent>
                {notice?.kind === "requestMicrophone" ? (
                  <p>
                    <bdi>{notice.caller}</bdi> 想请你在「<bdi>{notice.title}</bdi>
                    」中亲自录音。接受后不会开启麦克风。开始录音仍需你在梦境中操作并通过系统权限检查，工具无法取得音频。梦境声明的用途如下。
                  </p>
                ) : notice?.kind === "open" ? (
                  <p>
                    <bdi>{notice.caller}</bdi> 请求在「<bdi>{notice.title}</bdi>
                    」中打开下方页面，替换当前显示。请核对公开参数。仅返回打开结果，已获读取授权的工具仍可查看公开内容。
                  </p>
                ) : (
                  <p>
                    <bdi>{notice?.caller}</bdi> 请求在「<bdi>{notice?.title}</bdi>
                    」的空白输入框中填入下方文字。请核对内容，填入后由你手动处理。自动化将停止读取或操作该页面。
                  </p>
                )}
                <pre className="assistText">{question.value}</pre>
              </DialogContent>
              <DialogActions>
                <Button onClick={() => question.answer(false)}>取消</Button>
                <Button appearance="primary" onClick={(e) => question.answer(e.isTrusted)}>
                  {notice?.kind === "requestMicrophone"
                    ? "我会自行操作"
                    : notice?.kind === "open"
                      ? "仅本次打开"
                      : "仅填入本次草稿"}
                </Button>
              </DialogActions>
            </DialogBody>
          )}
        </DialogSurface>
      </Dialog>
    </>
  );
}
