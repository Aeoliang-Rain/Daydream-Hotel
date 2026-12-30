import { type Dict, ensure, uuid } from "./shared";

export type Reading = {
  kind: "read" | "clear";
  account: string;
  dream?: string;
  object?: string;
  layer?: string;
  source?: string;
  usage?: string;
  contents?: string[];
  changed?: boolean;
  persistent?: boolean;
  labels?: string[];
};
export type Choice = "once" | "run" | "always" | "clear";
export type Prompt = (reading: Reading, signal: AbortSignal) => Promise<Choice>;

async function promptChannel(id: string, signal: AbortSignal) {
  const controller = navigator.serviceWorker?.controller;
  if (controller) {
    // Firefox exposes ServiceWorkerContainer on dedicated workers. A direct
    // port continues to work when offline fetch is disabled by the browser.
    const exchange = new MessageChannel();
    return new Promise<string>((resolve, reject) => {
      const failure = () => finish();
      const timer = setTimeout(failure, 10000);
      function finish(channel?: string) {
        exchange.port1.close();
        clearTimeout(timer);
        signal.removeEventListener("abort", failure);
        if (channel) resolve(channel);
        else reject(Error("LOCAL_PRIVACY_UNAVAILABLE"));
      }
      signal.addEventListener("abort", failure, { once: true });
      if (signal.aborted) return failure();
      exchange.port1.onmessage = ({ data }) => finish(data?.channel);
      controller.postMessage({ read: id }, [exchange.port2]);
    });
  }
  const response = await fetch(new URL(`./approve/${id}`, location.href), {
    signal,
    redirect: "error",
    cache: "no-store",
    credentials: "omit",
  }).catch(() => {
    throw Error("LOCAL_PRIVACY_UNAVAILABLE");
  });
  ensure(
    response.ok && response.headers.get("content-type")?.startsWith("application/json"),
    "LOCAL_PRIVACY_UNAVAILABLE",
  );
  return (await response.json()).channel;
}

export function privatePrompt(notice: (id: string | undefined) => void): Prompt {
  let busy = false;
  return async (reading, signal) => {
    ensure(!busy, "BUSY");
    busy = true;
    try {
      const id = crypto.randomUUID();
      // No identities, privacy declarations or data go in the URL. The shell
      // checks the actual requesting Worker and the separately opened window.
      const secret = uuid(await promptChannel(id, signal));
      const channel = new BroadcastChannel(`ddh.read.${secret}`);
      return await new Promise<Choice>((resolve, reject) => {
        const cancel = () => finish();
        const timer = setTimeout(cancel, 105000);
        function finish(value?: Choice) {
          channel.close();
          clearTimeout(timer);
          signal.removeEventListener("abort", cancel);
          if (value) resolve(value);
          else reject(Error("LOCAL_PRIVACY_CANCELLED"));
        }
        signal.addEventListener("abort", cancel, { once: true });
        if (signal.aborted) return cancel();
        let displayed = false;
        channel.onmessage = ({ data }) => {
          if (!displayed && data === "ready") {
            displayed = true;
            channel.postMessage(reading);
            return;
          }
          const allowed =
            reading.kind === "clear"
              ? ["clear"]
              : reading.persistent
                ? ["once", "run", "always"]
                : ["once", "run"];
          finish(displayed && allowed.includes(data) ? data : undefined);
        };
        notice(id);
      });
    } finally {
      busy = false;
      notice(undefined);
    }
  };
}

export function inviteConfirmation(id: string | undefined) {
  document.getElementById("ddh-local-prompt")?.remove();
  if (!id) return;
  const dialog = document.createElement("dialog");
  dialog.id = "ddh-local-prompt";
  dialog.className = "ddh-confirm";
  const label = document.createElement("p");
  label.textContent = "请在独立窗口确认本机权限。关闭窗口会取消本次申请。";
  const launch = document.createElement("a");
  launch.href = `./index.html?ddh-confirm=${uuid(id)}`;
  launch.target = "_blank";
  launch.rel = "noopener noreferrer";
  launch.textContent = "打开本机确认窗口";
  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.textContent = "取消申请";
  cancel.onclick = () => dialog.close();
  dialog.onclose = () => {
    dialog.remove();
    window.dispatchEvent(new CustomEvent("ddh-private-cancel", { detail: id }));
  };
  dialog.append(label, launch, cancel);
  document.body.appendChild(dialog);
  dialog.showModal();
}

function cleanup(value: string) {
  return value.replace(/[\p{Cc}\p{Cf}]/gu, "");
}
export function renderConfirmation(root: HTMLElement, id: string) {
  const title = "白日梦酒店 · 本机确认";
  document.title = title;
  root.replaceChildren();
  const panel = document.createElement("main");
  panel.className = "ddh-confirm";
  root.append(panel);
  function line(tag: string, text: string) {
    const el = document.createElement(tag);
    el.textContent = cleanup(text);
    panel.append(el);
    return el;
  }
  let display: BroadcastChannel | undefined;
  let finished = false;
  const finish = (choice?: Choice) => {
    if (finished) return;
    finished = true;
    display?.postMessage(choice ?? "cancelled");
    display?.close();
    panel.replaceChildren();
    line("h1", choice ? "已确认本次选择" : "已取消本次申请");
    line("p", "请返回原窗口继续。");
    if (choice) window.close();
  };
  line("h1", title);
  const controller = navigator.serviceWorker?.controller;
  if (self !== top || window.opener || !controller || !/^[0-9a-f-]{36}$/.test(id)) return finish();
  const exchange = new MessageChannel();
  exchange.port1.onmessage = ({ data }) => {
    if (finished) return;
    exchange.port1.close();
    const channel = new BroadcastChannel(`ddh.read.${uuid((data as Dict).channel)}`);
    display = channel;
    channel.onmessage = ({ data: m }: { data: Reading }) => {
      channel.onmessage = null;
      if (finished) return;
      const button = (text: string, choice?: Choice) => {
        const b = document.createElement("button");
        b.type = "button";
        b.textContent = text;
        b.onclick = (e) => {
          if (!e.isTrusted || !document.hasFocus() || document.hidden) return;
          finish(choice);
        };
        panel.appendChild(b);
        return b;
      };
      if (m.changed) line("strong", "梦境已升级或用途已变更，请重新确认。");
      line("p", `当前账号　${m.account}`);
      if (m.kind === "clear") {
        line("h2", "恢复本机读取提醒");
        for (const item of m.labels ?? []) line("p", item);
        line("p", "已保存的资料会保留。再次读取这些对象时会重新询问。");
        button("清除以上免提醒选择", "clear");
      } else {
        line("h2", "允许读取本地隐私数据吗？");
        line("p", `梦境　${m.dream}`);
        line("p", `当前前端　${m.source}`);
        line("p", `梦境本地后端　${m.layer}`);
        line("p", `本地对象　${m.object}`);
        line("p", `声明用途　${m.usage}`);
        line("p", `包含内容　${m.contents?.join("、")}`);
        line("p", "酒店在此浏览器中授权。梦境本地后端决定交给前端显示的内容。");
        button("仅这一次", "once");
        button("本次运行", "run");
      }
      button("取消").focus();
      if (m.kind === "read" && m.persistent) {
        const advanced = document.createElement("details");
        const summary = document.createElement("summary");
        summary.textContent = "高级选项 · 永久免提醒";
        const risk = line(
          "p",
          "仅在你确认这些数据不再敏感时使用。之后的读取不会询问，随时可在本机偏好中撤销。",
        );
        const always = button("永久允许此项读取", "always");
        advanced.append(summary, risk, always);
        panel.append(advanced);
      }
    };
    channel.postMessage("ready");
  };
  controller.postMessage({ confirm: id }, [exchange.port2]);
  window.addEventListener("pagehide", () => finish(), { once: true });
  setTimeout(() => finish(), 100000);
}
