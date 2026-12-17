const byId = (id) => document.getElementById(id);
const submit = byId("submit");
const password = byId("password");
const email = byId("email");
const status = byId("status");
const controller = new AbortController();
const signal = controller.signal;
byId("domain").textContent = location.host;
const send = (path, data) =>
  fetch(`/auth/v1/${path}`, {
    method: "POST",
    credentials: "same-origin",
    mode: "same-origin",
    redirect: "error",
    headers: { "x-hotel-identity": "1", ...(data ? { "content-type": "application/json" } : {}) },
    body: data ? JSON.stringify(data) : undefined,
    cache: "no-store",
    signal,
  });
let busy = false;
let view = "login";
let registrationOpen = false;
const actions = {
  choice: ["确认是你", "继续", "请选择酒店为本次登录提供的验证方式。"],
  code: ["验证旅者身份", "确认验证码", "请输入本次登录收到的邮箱验证码。"],
  login: ["欢迎回来，旅者", "登录", ""],
  register: ["注册旅者账号", "发送验证邮件", "填写酒店登记信息，前往邮箱完成账号验证。"],
  reset: ["找回密码", "发送重置邮件", "输入注册时使用的邮箱，按邮件指引重置密码。"],
  confirm: [
    "验证邮箱",
    "核对链接",
    "从注册或找回密码的邮件中复制链接，粘贴到下方。请勿把链接分享给他人。",
  ],
  password: ["设置密码", "保存密码", ""],
};
const actionText = () => actions[view][1];
function clearSecrets() {
  for (const field of [password, byId("link"), byId("new"), byId("again")]) field.value = "";
}
let worker;
function message(text, waiting = false) {
  status.className = waiting ? "busy" : "";
  status.textContent = text;
}
function lock(value) {
  busy = value;
  for (const b of document.querySelectorAll("input,button")) b.disabled = value;
  submit.textContent = value ? "正在验证…" : actionText();
}
async function proof() {
  const response = await send("pow");
  if (response.status === 429) throw Error("limited");
  if (!response.ok) throw Error();
  const input = await response.text();
  const challenge = input.startsWith('"') ? JSON.parse(input) : input;
  return new Promise((resolve, reject) => {
    worker = new Worker("/auth/v1/hotel/proof.js", { type: "module" });
    const timer = setTimeout(() => reject(Error("timeout")), 45000);
    worker.onerror = () => {
      clearTimeout(timer);
      reject(Error("proof"));
    };
    worker.onmessage = ({ data }) => {
      clearTimeout(timer);
      if (data) resolve(data);
      else reject(Error("proof"));
    };
    worker.postMessage(challenge);
  });
}
function cleanup() {
  clearSecrets();
  forget();
  worker?.terminate();
  controller.abort();
}
addEventListener("pagehide", cleanup, { once: true });
addEventListener("pageshow", (e) => {
  if (e.persisted) location.reload();
});
async function provider(dest) {
  if (busy) return;
  lock(true);
  clearSecrets();
  try {
    const result = await send("hotel/provider");
    if (!result.ok) throw Error();
    location.replace(dest);
  } catch {
    message("认证已中断，请返回客户端重新发起登录。");
    lock(false);
  }
}
function change(mode) {
  if (busy) return;
  forget();
  view = mode;
  const challenge = mode === "choice" || mode === "code";
  byId("digits").required = mode === "code";
  byId("code").hidden = mode !== "code";
  byId("choices").hidden = mode !== "choice";
  byId("consent").hidden = true;
  byId("accept").required = false;
  submit.hidden = mode === "choice";
  const signingIn = mode === "login";
  const joining = mode === "register";
  clearSecrets();
  password.required = signingIn;
  byId("pass").hidden = !signingIn;
  byId("join").hidden = !(signingIn && registrationOpen);
  byId("back").hidden = signingIn;
  byId("names").hidden = !joining;
  const confirm = mode === "confirm";
  const setting = mode === "password";
  email.required = !(confirm || setting || challenge);
  byId("address").hidden = !email.required;
  if (!email.required) email.value = "";
  byId("verify").hidden = confirm || setting || challenge;
  byId("verification").hidden = !confirm;
  byId("set").hidden = !setting;
  byId("new").required = setting;
  byId("again").required = setting;
  byId("link").required = confirm;
  byId("welcome").textContent = actions[mode][0];
  byId("hint").textContent = actions[mode][2];
  byId("hint").hidden = signingIn;
  document.title = `${byId("welcome").textContent} · 白日梦酒店`;
  submit.textContent = actionText();
  message("");
  (confirm ? byId("link") : setting ? byId("new") : challenge ? byId("digits") : email).focus();
}
fetch("/auth/v1/hotel/registration", {
  headers: { "x-hotel-identity": "1" },
  mode: "same-origin",
  redirect: "error",
  signal,
})
  .then((r) => r.json())
  .then((v) => {
    registrationOpen = v.result === "open";
    byId("join").hidden = !(registrationOpen && view === "login" && !consent);
  })
  .catch(() => {});
byId("verify").onclick = () => change("confirm");
byId("forgot").onclick = () => change("reset");
byId("register").onclick = () => change("register");
byId("digits").addEventListener("input", (event) => {
  const field = event.currentTarget;
  field.value = field.value.replace(/\s/g, "");
});
let consent;
let factor;
let deadline;
let resendTimer;
let activeCredential;
function forget() {
  consent = undefined;
  factor = undefined;
  byId("digits").value = "";
  byId("accept").checked = false;
  byId("terms").textContent = "";
  byId("choices").replaceChildren();
  clearTimeout(deadline);
  clearTimeout(resendTimer);
  activeCredential?.abort();
}
function factorMessage(text) {
  lock(false);
  change("login");
  message(text);
}
function scheduleResend() {
  byId("resend").hidden = true;
  clearTimeout(resendTimer);
  resendTimer = setTimeout(() => {
    if (view === "code") byId("resend").hidden = false;
  }, 30000);
}
const verify = (action, id, extra) => send("hotel/factor", { action, id, ...extra });
function back() {
  if (factor || consent) void verify("cancel", factor ?? consent).catch(() => {});
  change("login");
}
function follow(out) {
  const next = new URL(out.callback);
  if (
    next.origin === location.origin ||
    next.searchParams.get("state") !== new URL(location.href).searchParams.get("state")
  )
    throw Error();
  location.replace(next.href);
}
function promptConsent(out) {
  change("login");
  consent = out.id;
  byId("consent").hidden = false;
  byId("accept").required = true;
  byId("terms").textContent = [
    out.name,
    out.intro,
    "允许客户端通过 OpenID 确认当前旅者身份。",
    out.description,
    out.terms,
  ]
    .filter(Boolean)
    .join("\n");
  byId("back").hidden = false;
  byId("join").hidden = true;
  message("请阅读授权内容。确认后重新输入密码登录。");
  byId("accept").focus();
}
email.addEventListener("input", () => {
  if (consent) change("login");
});
function choose(list) {
  change("choice");
  for (const [index, item] of list.entries()) {
    const btn = document.createElement("button");
    btn.className = "more";
    btn.type = "button";
    btn.textContent = item.kind === "passkey" ? "使用通行密钥" : "发送邮箱验证码";
    btn.onclick = () => begin(item);
    byId("choices").append(btn);
    if (!index) btn.focus();
  }
}
const bytesOf = (s) => {
  const value = s.replaceAll("-", "+").replaceAll("_", "/");
  return Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
};
const encoded = (bytes) =>
  btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
async function requestKey(options, remaining) {
  if (!window.isSecureContext || !navigator.credentials) throw Error();
  activeCredential = new AbortController();
  const publicKey = {
    ...options,
    timeout: Math.min(remaining * 1000, 90000),
    challenge: bytesOf(options.challenge),
  };
  if (publicKey.allowCredentials)
    publicKey.allowCredentials = publicKey.allowCredentials.map((c) => ({
      ...c,
      id: bytesOf(c.id),
    }));
  const cred = await navigator.credentials.get({ publicKey, signal: activeCredential.signal });
  if (!cred || cred.type !== "public-key") throw Error();
  const data = cred.response;
  return {
    type: cred.type,
    id: cred.id,
    rawId: encoded(cred.rawId),
    extensions: cred.getClientExtensionResults(),
    response: {
      authenticatorData: encoded(data.authenticatorData),
      clientDataJSON: encoded(data.clientDataJSON),
      signature: encoded(data.signature),
      userHandle: data.userHandle ? encoded(data.userHandle) : undefined,
    },
  };
}
async function begin(item) {
  if (busy) return;
  lock(true);
  message("正在准备验证…", true);
  try {
    const r = await verify("start", item.id);
    const data = await r.json();
    if (!r.ok) throw Error();
    if (data.result === "email") {
      lock(false);
      change("code");
      factor = data.id;
      scheduleResend();
      deadline = setTimeout(() => {
        if (!busy && view === "code") factorMessage("验证码已过期，请重新登录。");
      }, data.remaining * 1000);
      return;
    }
    if (data.result !== "passkey") throw Error();
    message("请在系统窗口中完成通行密钥验证。", true);
    const assertion = await requestKey(data.options, data.remaining);
    const finish = await verify("finish", data.id, { assertion });
    const out = await finish.json();
    if (finish.status === 202 && out.result === "return") {
      follow(out);
      return;
    }
    throw Error();
  } catch {
    factorMessage("验证已取消或未通过，请重新登录或使用其他验证方式。");
  }
}
byId("resend").onclick = async () => {
  if (busy || !factor) return;
  lock(true);
  try {
    const r = await verify("resend", factor);
    if (!r.ok) throw Error();
    message("已请求重新发送，请查看最新邮件。", true);
    scheduleResend();
  } catch {
    message("重新发送未成功，请稍后再试。");
  } finally {
    lock(false);
    byId("digits").focus();
  }
};

byId("back").onclick = back;
byId("more").onclick = () => provider(location.href);
email.addEventListener("keydown", (e) => {
  if (view === "login" && !password.value && e.key === "Enter" && !e.isComposing) {
    e.preventDefault();
    password.focus();
  }
});
document.querySelector("form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (busy) return;
  if (view === "password" && byId("new").value !== byId("again").value) {
    message("两次密码不一致，请重新确认。");
    byId("again").value = "";
    byId("again").focus();
    return;
  }
  lock(true);
  let leaving = false;
  try {
    message("正在验证登录请求…", true);
    let result;
    if (view === "code") {
      result = verify("finish", factor, { otp: byId("digits").value });
      byId("digits").value = "";
    } else if (view === "choice") {
      throw Error();
    } else if (view === "confirm")
      result = send("hotel/confirm", { link: byId("link").value.trim() });
    else if (view === "password") result = send("hotel/password", { password: byId("new").value });
    else {
      const pow = await proof();
      const data = { email: email.value.trim(), pow };
      if (view === "login") {
        data.password = password.value;
        if (consent && byId("accept").checked) data.consent = consent;
      }
      if (view === "register") {
        data.given_name = byId("given").value.trim();
        data.family_name = byId("family").value.trim();
      }
      result = send(
        view === "login"
          ? "oidc/authorize"
          : view === "register"
            ? "hotel/registration"
            : "hotel/reset",
        data,
      );
      data.password = undefined;
    }
    clearSecrets();
    const response = await result;
    const out = await response.json();
    if (response.status === 202 && out.result === "return") {
      follow(out);
      leaving = true;
    } else if (out.result === "consent") {
      lock(false);
      promptConsent(out);
    } else if (out.result === "choices") {
      lock(false);
      choose(out.options);
    } else if (view === "code" || out.error === "FACTOR_EXPIRED") {
      factorMessage("验证未通过或已过期，请重新登录。");
    } else if (out.result === "verified") {
      lock(false);
      const p = out.policy;
      const rules = [`长度 ${p.length_min} 至 ${p.length_max} 个字符`];
      for (const [key, name] of [
        ["include_lower_case", "小写字母"],
        ["include_upper_case", "大写字母"],
        ["include_digits", "数字"],
        ["include_special", "特殊字符"],
      ]) {
        if (p[key]) rules.push(`至少 ${p[key]} 个${name}`);
      }
      if (p.not_recently_used) rules.push(`不能与最近 ${p.not_recently_used} 次密码相同`);
      actions.password[2] = `${rules.join("，")}。`;
      change("password");
    } else if (out.result === "changed") {
      lock(false);
      change("login");
      message("密码已设置。请使用新密码登录。");
      status.className = "done";
    } else if (out.result === "invalid" || (view === "confirm" && response.status === 403)) {
      lock(false);
      change("confirm");
      message("验证未完成，请确认是本酒店最新的邮件。若需额外验证，请选择其他验证方式。");
    } else if (out.result === "policy") {
      message("未能设置密码。请检查密码要求，若需额外验证，请选择其他验证方式。");
    } else if (out.result === "letter") {
      message("若信息符合酒店要求，邮件将送到该邮箱。请检查收件箱和垃圾邮件。");
      status.className = "done";
    } else if (out.result === "closed") {
      registrationOpen = false;
      message("酒店暂未开放注册，请返回登录。");
    } else if (out.result === "requirements") {
      message("请检查所填信息。如酒店有额外要求，请使用其他验证方式。");
    } else if (out.result === "provider") {
      message("请点“其他验证方式”，在身份服务中继续完成验证。");
    } else if (out.result === "limited") {
      message("请求过于频繁，请稍后再试。");
    } else if (out.result === "rejected") {
      message("登录未成功，请检查邮箱和密码，或使用其他验证方式。");
    } else {
      message("登录请求已失效，请回到客户端重试。");
    }
  } catch (err) {
    if (view === "code") {
      factorMessage("验证已中断，请重新登录。");
      return;
    }
    message(
      err.message === "limited"
        ? "请求过于频繁，请稍后再试。"
        : "暂时无法完成验证，请重新登录或使用其他验证方式。",
    );
  } finally {
    worker?.terminate();
    clearSecrets();
    if (!leaving && busy) {
      lock(false);
      if (view === "login") password.focus();
      else if (view === "password") byId("new").focus();
      else byId("verify").focus();
    }
  }
});
submit.disabled = false;
