// Independent, same-window flows only. No postMessage, web storage,
// arbitrary upstream fetches, or credentials shared with a product page.
function only(url, key) {
  const values = url.searchParams.getAll(key);
  if (values.length !== 1 || !values[0]) throw Error("missing or repeated field");
  return values[0];
}

export function callbackDestination(current, out) {
  const request = new URL(current);
  const next = new URL(out.callback);
  const expected = only(request, "redirect_uri");
  if (
    next.username || next.password || next.hash || next.href.includes("#") ||
    next.href.split("?")[0] !== expected || next.searchParams.has("error") ||
    only(next, "state") !== only(request, "state") || !only(next, "code")
  )
    throw Error("callback mismatch");
  if (next.origin === request.origin) {
    if (
      next.protocol !== "https:" ||
      !["traveler", "studio", "admin"].includes(out.isolatedProduct) ||
      next.pathname !== "/" + out.isolatedProduct + "/client/callback"
    )
      throw Error("missing isolated product");
  } else if (out.isolatedProduct !== undefined || (
    next.protocol !== "https:" && !(
      next.protocol === "http:" && next.hostname === "127.0.0.1" &&
      Number(next.port) >= 1024 && next.pathname === "/client/callback"
    )
  )) {
    throw Error("invalid callback transport");
  }
  return next.href;
}

export function identityConnections({
  byId, send, proof, signal, prepare, complete, selection, refresh, run, account,
  view, report, mailDone,
}) {
  const panel = byId("connectionAction");
  let working = false;
  let timer;
  const element = (tag, value, cls) => {
    const e = document.createElement(tag);
    e.textContent = value;
    if (cls) e.className = cls;
    panel.append(e);
    return e;
  };
  function clear() {
    clearTimeout(timer);
    panel.hidden = true;
    panel.replaceChildren();
  }
  function page(title) {
    clear();
    byId("account").hidden = byId("regular").hidden = byId("hint").hidden = true;
    byId("welcome").textContent = "白日梦酒店";
    panel.hidden = false;
    document.title = title + " · 白日梦酒店";
    const h = element("h2", title);
    h.id = "connectionTitle";
    h.tabIndex = -1;
    h.focus();
  }
  function note(text) {
    const p = element("p", text);
    p.setAttribute("role", "status");
  }
  function button(label, task, primary = false) {
    const b = element("button", label, primary ? "primary" : "more");
    b.type = "button";
    b.onclick = () => perform(task);
    return b;
  }
  function leave(label = "返回酒店认证") {
    button(label, () => location.reload());
  }
  async function perform(task) {
    if (working) return;
    working = true;
    const controls = [...panel.querySelectorAll("button,input")].filter((b) => !b.disabled);
    for (const b of controls) b.disabled = true;
    try {
      await task();
    } catch {
      page("未能确认操作");
      note("请求可能已过期，或身份服务未确认结果。请重新打开认证窗口核对账号状态，不要重复提交。");
      leave();
    } finally {
      for (const b of controls) b.disabled = false;
      working = false;
    }
  }
  async function submit(data) {
    const r = await send("hotel/federation", data);
    if (!r.ok) throw Error();
    return { status: r.status, out: await r.json() };
  }
  function cancel(id) {
    button("取消并返回", async () => {
      await submit({ action: "cancel", id });
      location.reload();
    });
  }

  function mail(data) {
    page("撤销陌生地点登录");
    element("p", "邮件中报告的地址");
    element("bdi", data.address);
    element("p", "请核对邮件和登录记录。确认后，身份服务将尝试结束该账号的全部身份会话，撤销刷新令牌并清除已记住的登录地点。酒店业务会话需另行检查。");
    note("请在 " + data.remaining + " 秒内决定。");
    const decide = async (confirm) => {
      const r = await send("hotel/revoke-mail", { id: data.id, confirm });
      const out = await r.json();
      if (!r.ok || out.result !== (confirm ? "revocationSubmitted" : "cancelled")) throw Error();
      clear();
      mailDone(confirm);
    };
    button("确认撤销全部身份会话", () => decide(true), true);
    button("取消", () => decide(false));
  }

  function begin(linking) {
    if (!prepare()) return;
    const choice = linking ? {} : selection();
    page(linking ? "绑定外部身份" : "选择身份提供者");
    note("正在读取本酒店开放的提供者…");
    void perform(async () => {
      const r = await fetch("/auth/v1/hotel/federation", {
        headers: { "x-hotel-identity": "1" }, credentials: "same-origin",
        mode: "same-origin", redirect: "error", cache: "no-store", signal,
      });
      if (!r.ok) throw Error();
      const out = await r.json();
      page(linking ? "绑定外部身份" : "选择身份提供者");
      if (out.result === "restricted") {
        note("这个隔离窗口只允许访问酒店。若酒店提供独立来源的浏览器登录，请关闭窗口后自行选择该入口。");
      } else if (out.result !== "providers" || !out.choices.length) {
        note("本酒店暂无可用的外部登录方式。");
      } else {
        element("p", linking
          ? "前往提供者验证后回到这里，核对当前账号并确认绑定。"
          : "请核对提供者网址。返回本酒店后，还需确认并完成本次验证。");
        for (const provider of out.choices) {
          const select = () => {
            if (provider.handle) {
              page("验证 ATProto 身份");
              const label = element("label", "账号名称或 DID");
              label.htmlFor = "providerHandle";
              const field = element("input", "");
              field.id = "providerHandle";
              field.autocomplete = "off";
              field.maxLength = 512;
              button("继续", () => start({ ...choice, provider: provider.id, handle: field.value.trim() }), true);
              leave();
              field.focus();
              return;
            }
            return start({ ...choice, provider: provider.id });
          };
          button(provider.name, select);
        }
      }
      leave();
    });
  }
  async function start(choice) {
    const { out } = await submit({ action: "begin", ...choice, pow: await proof() });
    if (out.result === "consent") {
      page("核对应用授权");
      element("p", [out.name, out.intro, out.terms].filter(Boolean).join(" · "));
      for (const scope of out.scopes) {
        element("p", [scope.warning && "请留意", scope.name, scope.description].filter(Boolean).join(" · "));
      }
      button("同意以上授权并继续", () => start({ ...choice, consent: out.id }), true);
      leave("不同意，返回");
      return;
    }
    if (out.result !== "depart") throw Error();
    const target = new URL(out.target);
    if (target.protocol !== "https:" || target.origin === location.origin ||
        target.password || target.username || target.hash) throw Error();
    page("即将前往外部身份提供者");
    element("p", out.name);
    element("bdi", target.origin);
    element("p", "请仔细核对网址。仅在信任该提供者时继续，不要在外部页面填写酒店密码。");
    button("前往验证", () => location.replace(target.href), true);
    cancel(out.id);
  }

  function resume(data) {
    page(data.link ? "确认绑定外部身份" : data.manage ? "继续管理登录身份" : "继续登录");
    element("p", data.name);
    element("bdi", data.origin);
    if (!data.ready) {
      note("验证未完成或已取消。请返回后重新选择登录方式。");
      cancel(data.id);
      return;
    }
    if (data.link) {
      element("p", "将外部身份与以下酒店账号绑定，之后可通过该提供者登录此账号。");
      element("bdi", data.link);
    } else if (data.manage) {
      element("p", "本次只管理账号，不会登录酒店客户端。");
    } else {
      const product = { traveler: "白日梦酒店", admin: "酒店后台", studio: "造梦空间" };
      const presets = { personal: "个人", temporary: "临时", incognito: "无痕", script: "脚本", custom: "自定义" };
      const permissions = {
        cloudPrivacyRead: "读取云端隐私数据", payment: "付费或扣减积分",
        destructiveDelete: "不可逆删除", outboundSend: "代为对外发送",
        crossDreamDelegation: "跨梦境委托", studioPublish: "构建与发布上架",
      };
      const label = data.cloudAllowed.length ? "自定义" : presets[data.preset];
      element("p", product[data.client] + " · " + label + "预设");
      element("p", data.cloudAllowed.length
        ? "本次预选的高风险云端权限包括 " + data.cloudAllowed.map((p) => permissions[p] || p).join("、")
        : "本次没有预选高风险云端权限。");
      const tool = data.visit?.tool;
      if (tool) element("p", "同时为工具 " + tool.name + " 登录，请核对配对号 " + tool.pair);
      element("p", "完成验证后，还需独立确认本机保留方式与权限。");
    }
    const confirm = button(data.link ? "确认绑定" : "确认并继续", async () => {
      const { out, status } = await submit({ action: "finish", id: data.id });
      clear();
      await complete(out, status, data.manage);
    }, true);
    cancel(data.id);
    timer = setTimeout(() => {
      confirm.disabled = true;
      note("本次确认已过期，请重新登录。");
    }, data.remaining * 1000);
  }

  function clearDevice() {
    byId("deviceCode").value = "";
    byId("deviceTarget").replaceChildren();
    byId("deviceScopes").replaceChildren();
    byId("acceptDevice").onclick = byId("declineDevice").onclick = null;
    byId("deviceReview").hidden = true;
    byId("deviceEntry").hidden = false;
  }
  byId("openDevice").onclick = () => {
    view("deviceAuthorization");
    clearDevice();
    report("");
    byId("deviceCode").focus();
  };
  byId("reviewDevice").onclick = () => {
    const code = byId("deviceCode").value.trim();
    if (!/^[a-zA-Z0-9]{1,64}$/.test(code)) {
      report("请按设备显示的大小写输入字母和数字。");
      byId("deviceCode").focus();
      return;
    }
    void run(async () => {
      const data = await account({ action: "reviewDevice", code, proof: await proof() });
      if (data.result !== "reviewDevice") throw Error();
      byId("deviceCode").value = "";
      byId("deviceEntry").hidden = true;
      byId("deviceTarget").textContent = code;
      byId("deviceScopes").textContent = data.scopes || "身份服务未列明范围";
      byId("deviceReview").hidden = false;
      report("请在 " + data.remaining + " 秒内核对。返回概览会取消本次确认。", true);
      const decide = (accept) => run(async () => {
        const check = await proof();
        const answer = await account({
          action: "decideDevice", id: data.id, accept, check, proof: await proof(),
        });
        if (answer.result !== "deviceDecision" || answer.accepted !== accept) throw Error();
        clearDevice();
        await refresh(accept ? "已批准设备登录，请回到设备继续。" : "已拒绝该设备的请求。");
      });
      byId("acceptDevice").onclick = () => decide(true);
      byId("declineDevice").onclick = () => decide(false);
      byId("deviceTitle").focus();
    });
  };
  byId("useProvider").onclick = () => begin(false);
  byId("linkProvider").onclick = () => begin(true);
  addEventListener("pagehide", () => { clear(); clearDevice(); });
  return { mail, resume, clear, clearDevice };
}
