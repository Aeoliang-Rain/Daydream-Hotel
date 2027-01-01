import { identityTools } from "./catalog.js";
import { callbackDestination, identityConnections } from "./connections.js";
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
    // On a no-referrer page some engines otherwise send a null Origin for
    // same-origin POST. Share only the origin, never the login path or query.
    referrerPolicy: "strict-origin",
    redirect: "error",
    headers: { "x-hotel-identity": "1", ...(data ? { "content-type": "application/json" } : {}) },
    body: data ? JSON.stringify(data) : undefined,
    cache: "no-store",
    signal,
  });
let busy = false;
let passwordless = false;
let view = "login";
let visit;
// The signed preset seeds the local review. Editing cloud choices changes
// the visible label only. Both login paths submit the exact selected list.
let initialPreset = "personal";
let submittedEmail = "";
// The identity page knows the product, not whether the return surface is a native app.
// Keep these descriptions in step with AccountRetention and effective_staged_retention.
const personalRetention = "记住账号，保留本机数据和设备密钥，保持登录，允许自动登录和后台在线。";
const presetScope = {
  personal: `「个人」会${personalRetention}`,
  temporary: "「临时」只记住账号和设备密钥，不保留本机数据，不保持登录、自动登录或后台在线。",
  incognito:
    "「无痕」不记住账号，不保留本机数据和设备密钥，不保持登录、自动登录或后台在线。浏览器和系统仍可能保留访问记录。",
  script: `「脚本」会${personalRetention}默认勾选六项普通本机权限，可逐项取消。工具仍须另行授权。`,
  custom: "「自定义」沿用这台设备的账号、数据、密钥、登录及后台设置，请在本机确认时逐项核对。",
};
function syncCloudPermsUi() {
  const card = byId("cloudPermsDisclosure");
  const label = byId("cloudPermsLabel");
  const badge = byId("cloudPermsCount");
  const activeCount = selectedCloudAllowed().length;
  const labelPreset = activeCount ? "custom" : initialPreset;
  for (const radio of document.querySelectorAll('input[name="loginPreset"]')) {
    radio.checked = radio.value === labelPreset;
  }
  byId("presetScope").textContent =
    (labelPreset !== initialPreset ? "已切换为自定义。账号保留方式和本地权限沿用原预设。" : "") +
    presetScope[initialPreset] +
    "登录后请在独立界面确认本地权限和保留方式。未勾选的项目仍可按需申请，需本人确认的操作会单独提示。" +
    "已选高风险云端权限 " + activeCount + " 项。";
  if (card) card.classList.toggle("has-active", activeCount > 0);
  if (label) {
    label.textContent = activeCount > 0 ? "高风险云端权限" : "高风险云端权限（默认全部关闭）";
  }
  if (badge) {
    badge.hidden = activeCount === 0;
    badge.textContent = activeCount > 0 ? `已开启 ${activeCount} 项` : "";
  }
}
function resetCloudChoices() {
  initialPreset = "personal";
  submittedEmail = "";
  byId("cloudPrivacy").checked = false;
  for (const cb of document.querySelectorAll(".cloud-perm")) cb.checked = false;
  const card = byId("cloudPermsDisclosure");
  if (card) card.open = false;
  syncCloudPermsUi();
}
function selectedCloudAllowed() {
  const out = [];
  if (byId("cloudPrivacy").checked) out.push("cloudPrivacyRead");
  for (const cb of document.querySelectorAll(".cloud-perm")) {
    if (cb.checked && !cb.closest("[hidden]")) out.push(cb.dataset.perm);
  }
  return out;
}
for (const r of document.querySelectorAll('input[name="loginPreset"]')) {
  r.addEventListener("change", () => {
    if (!r.checked) return;
    initialPreset = r.value;
    const card = byId("cloudPermsDisclosure");
    if (initialPreset === "custom") {
      if (card) card.open = true;
    } else {
      // High-risk cloud permissions are never pre-checked by any preset.
      byId("cloudPrivacy").checked = false;
      for (const cb of document.querySelectorAll(".cloud-perm")) cb.checked = false;
      if (card) card.open = false;
    }
    syncCloudPermsUi();
  });
}
for (const cb of [byId("cloudPrivacy"), ...document.querySelectorAll(".cloud-perm")]) {
  cb.addEventListener("change", () => {
    const card = byId("cloudPermsDisclosure");
    if (card) card.open = true;
    syncCloudPermsUi();
  });
}
function visitChoice() {
  const show = visit && view === "login" && !accountMode;
  byId("admission").hidden = !admission || accountMode || view !== "login";
  byId("cloudChoice").hidden = !show;
  byId("studioPublishRow").hidden = !(show && visit.client === "studio");
  if (!show) resetCloudChoices();
  else syncCloudPermsUi();
  if (show) {
    const client = { traveler: "白日梦酒店", admin: "酒店后台", studio: "造梦空间" }[visit.client];
    const scope = visit.tool
      ? `还包括经你另行授权的 AI「${visit.tool.name}」（自报名称）。请核对配对号 ${visit.tool.pair}。若不是你的工具，请取消登录。其他工具和设备不会继承。`
      : "未包含 AI 或其他设备。";
    byId("visitScope").textContent =
      `${location.host} · 客户端自称「${client}」（无法核验是否被篡改，请仅在可信酒店客户端登录）。高风险权限默认关闭，修改后转为自定义。本地权限和账号保留方式须由你另行确认。取消或超时将撤销本次云端登录。${scope}`;
  }
}
window.addEventListener("pageshow", (e) => {
  if (e.persisted) resetCloudChoices();
});
let registrationOpen = false;
let entryReady = false;
let signupFields = {};
const signupEntries = [
  ["family_name", "family", "姓氏", "family-name"],
  ["given_name", "given", "名字", "given-name"],
  ["preferred_username", "alias", "首选用户名", "nickname"],
  ["birthdate", "birthdate", "出生日期", "bday", "date"],
  ["phone", "phone", "联系电话", "tel", "tel"],
  ["street", "street", "街道地址", "street-address"],
  ["zip", "zip", "邮政编码", "postal-code"],
  ["city", "city", "城市", "address-level2"],
  ["country", "country", "国家或地区", "country-name"],
  ["tz", "tz", "时区", "off"],
];
function signupForm(joining) {
  const names = byId("names");
  names.replaceChildren();
  if (!joining) return;
  const optional = document.createElement("details");
  const heading = document.createElement("summary");
  heading.textContent = "补充资料（选填）";
  for (const [field, id, label, complete, type] of signupEntries) {
    const rule = signupFields[field];
    if (!rule) continue;
    const input = document.createElement("input");
    input.id = id;
    input.autocomplete = complete;
    input.type = type || "text";
    input.required = rule === "required";
    if (field === "tz") input.placeholder = "例如 Asia/Shanghai";
    if (field === "phone") input.placeholder = "例如 +8613800000000";
    const title = document.createElement("label");
    title.htmlFor = id;
    title.textContent = label + (input.required ? "（必填）" : "（选填）");
    const target = input.required || field.endsWith("_name") ? names : optional;
    target.append(title, input);
  }
  if (optional.childElementCount) {
    optional.prepend(heading);
    names.append(optional);
  }
}
const admission = new URL(location.href).searchParams.get("scope") === "openid email";
const entryNotice = admission
  ? "首次登录时，酒店会根据已验证的邮箱为你开通普通旅者身份。"
  : "注册仅创建登录账号。进入酒店还需管理员为你开通相应权限。";
byId("admission").hidden = !admission;
const actions = {
  choice: ["确认是你", "继续", "请选择酒店为本次登录提供的验证方式。"],
  code: ["验证旅者身份", "确认验证码", "请输入本次登录收到的邮箱验证码。"],
  login: ["欢迎回来，旅者", "登录", ""],
  register: ["注册旅者账号", "发送验证邮件", entryNotice],
  reset: ["找回密码", "发送重置邮件", "输入注册时使用的邮箱，按邮件指引重置密码。"],
  confirm: [
    "核对酒店邮件",
    "核对链接",
    "粘贴注册、更换邮箱、找回密码或陌生地点登录提醒中的完整链接。撤销会话需要另行确认，请勿分享链接。",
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
  const current = new Worker("/auth/v1/hotel/proof.js", { type: "module" });
  worker = current;
  let timer;
  try {
    return await new Promise((resolve, reject) => {
      timer = setTimeout(() => reject(Error("timeout")), 45000);
      current.onerror = () => reject(Error("proof"));
      current.onmessage = ({ data }) => {
        if (data) resolve(data);
        else reject(Error("proof"));
      };
      current.postMessage(challenge);
    });
  } finally {
    clearTimeout(timer);
    current.terminate();
    if (worker === current) worker = undefined;
  }
}
function cleanup() {
  activeCredential?.abort();
  for (const input of byId("account").querySelectorAll("input")) input.value = "";
  clearSecrets();
  forget();
  worker?.terminate();
  controller.abort();
}
addEventListener("pagehide", cleanup, { once: true });
addEventListener("pageshow", (e) => {
  if (e.persisted) location.reload();
});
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
  visitChoice();
  const joining = mode === "register";
  clearSecrets();
  if (!signingIn && !challenge) passwordless = false;
  password.required = signingIn && !passwordless;
  byId("pass").hidden = !password.required;
  byId("passkeyLogin").hidden = !signingIn;
  byId("useProvider").hidden = !entryReady || !signingIn || passwordless;
  byId("passkeyLogin").textContent = passwordless ? "改用密码" : "使用无密码账号";
  byId("join").hidden = !(signingIn && registrationOpen);
  byId("back").hidden = signingIn;
  byId("names").hidden = !joining;
  signupForm(joining);
  const confirm = mode === "confirm";
  const setting = mode === "password";
  email.required = !(confirm || setting || challenge);
  byId("address").hidden = !email.required;
  if (!email.required) email.value = "";
  byId("verify").hidden = confirm || setting || challenge;
  byId("verification").hidden = !confirm;
  byId("set").hidden = !setting;
  byId("newKeyName").value = "";
  byId("new").required = setting;
  byId("again").required = setting;
  byId("link").required = confirm;
  byId("welcome").textContent = actions[mode][0];
  byId("hint").textContent = actions[mode][2];
  byId("hint").hidden = signingIn && !accountMode;
  byId("manage").hidden = !signingIn;
  if (signingIn && passwordless) {
    byId("hint").hidden = false;
    byId("hint").textContent = "输入无密码账号的邮箱，再用系统通行密钥验证。";
  }
  if (accountMode) {
    byId("join").hidden = true;
    byId("verify").hidden = true;
    byId("forgot").hidden = true;
  } else byId("forgot").hidden = passwordless || !signingIn;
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
  .then((r) => {
    if (!r.ok) throw Error();
    return r.json();
  })
  .then((v) => {
    if (v.result === "account") return openAccount();
    // A federated response can still lead back to the sign-in screen
    // after a factor or terms prompt. Keep the original client visible.
    visit = v.visit;
    if (v.result === "federation") return connections.resume(v);
    if (!["open", "closed"].includes(v.result)) throw Error();
    entryReady = true;
    submit.disabled = false;
    byId("useProvider").hidden = view !== "login" || passwordless || !!consent;
    visitChoice();
    registrationOpen = v.result === "open";
    signupFields = v.fields || {};
    byId("join").hidden = !(registrationOpen && view === "login" && !consent && !accountMode);
  })
  .catch(() => message("无法确认本次登录配置，请返回客户端重新发起。"));
byId("verify").onclick = () => change("confirm");
byId("passkeyLogin").onclick = () => {
  if (busy) return;
  passwordless = !passwordless;
  change("login");
};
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
  location.replace(callbackDestination(location.href, out));
}
function promptConsent(out) {
  change("login");
  consent = out.id;
  byId("useProvider").hidden = true;
  byId("consent").hidden = false;
  byId("accept").required = true;
  byId("terms").textContent = [
    out.name,
    out.intro,
    "允许客户端通过 OpenID 确认当前旅者身份。",
    admission ? "同时允许客户端后端核验邮箱与验证状态。" : "",
    ...(out.scopes || []).map((s) => [s.warning && "请留意", s.name, s.description].filter(Boolean).join(" · ")),
    out.terms,
  ]
    .filter(Boolean)
    .join("\n");
  byId("back").hidden = false;
  byId("join").hidden = true;
  message(
    passwordless
      ? "请阅读授权内容。确认后使用通行密钥登录。"
      : "请阅读授权内容。确认后重新输入密码登录。",
  );
  byId("accept").focus();
}
email.addEventListener("input", () => {
  const current = email.value.trim().toLowerCase();
  if (consent || (submittedEmail && current !== submittedEmail)) {
    submittedEmail = "";
    resetCloudChoices();
    if (consent) change("login");
  }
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
async function requiredProfile() {
  await openAccount();
  accountMessage("身份服务要求补充资料。请在个人身份设置中更新，结束管理后重新登录。");
}

function showIdentityTerms(state) {
  lock(false);
  forget();
  clearSecrets();
  const panel = byId("identityTerms");
  const actions = ["termsAccept", "termsLater", "termsCancel"];
  byId("regular").hidden = true;
  byId("welcome").textContent = "核对服务条款";
  byId("hint").hidden = true;
  panel.hidden = false;
  byId("termsLater").hidden = !state.optional;
  byId("termsVersion").textContent = "版本 " + state.version + (state.html ? " · 以下为条款原文，包含 HTML 标记。" : "");
  byId("termsContent").textContent = state.content;
  byId("termsTitle").focus();
  byId("termsFeedback").textContent = "请先阅读，再选择是否继续本次登录。";
  let alive = true;
  function clear() {
    panel.hidden = true;
    byId("termsContent").replaceChildren();
    byId("regular").hidden = false;
    for (const name of actions) byId(name).onclick = null;
  }
  const timer = setTimeout(() => {
    if (alive) {
      alive = false;
      clear();
      factorMessage("条款确认已超时，请重新登录。");
    }
  }, state.remaining * 1000);
  async function choose(accept) {
    if (!alive) return;
    alive = false;
    clearTimeout(timer);
    lock(true);
    try {
      const result = await send("hotel/terms", { id: state.id, accept });
      const data = await result.json();
      clear();
      if (data.result === "cancelled") {
        factorMessage("已取消本次登录。");
        return;
      }
      if (data.result === "profileUpdate") return requiredProfile();
      if (data.result === "account") return openAccount();
      if (result.status !== 202 || data.result !== "return") throw Error();
      follow(data);
    } catch {
      clear();
      factorMessage("条款可能已更新，或确认已过期。请重新登录核对。");
    }
  }
  byId("termsAccept").onclick = () => choose(true);
  byId("termsLater").onclick = () => choose(false);
  byId("termsCancel").onclick = () => choose(undefined);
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
    if (passwordless) data.options.userVerification = "required";
    const assertion = await requestKey(data.options, data.remaining);
    const finish = await verify("finish", data.id, { assertion });
    const out = await finish.json();
    if (out.result === "terms") return showIdentityTerms(out);
    if (out.result === "profileUpdate") return requiredProfile();
    if (out.result === "account") return openAccount();
    if (finish.status === 202 && out.result === "return") {
      follow(out);
      return;
    }
    throw Error();
  } catch {
    factorMessage("验证已取消或未通过，请重新登录或选择已设置的通行密钥。");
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
email.addEventListener("keydown", (e) => {
  if (view === "login" && !passwordless && !password.value && e.key === "Enter" && !e.isComposing) {
    e.preventDefault();
    password.focus();
  }
});
document.querySelector("form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (busy || !entryReady) return;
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
        if (accountMode) data.manage = true;
        else {
          submittedEmail = data.email.toLowerCase();
          if (visit) {
            const allowed = selectedCloudAllowed();
            data.preset = initialPreset;
            data.cloudAllowed = allowed;
            if (allowed.includes("cloudPrivacyRead")) data.cloudPrivacy = true;
          }
        }
        if (passwordless) data.passwordless = true;
        else data.password = password.value;
        if (consent && byId("accept").checked) data.consent = consent;
      }
      if (view === "register") {
        for (const [field, id] of signupEntries) {
          const value = byId(id)?.value.trim();
          if (!value) continue;
          if (["given_name", "family_name", "preferred_username"].includes(field)) {
            data[field] = value;
          } else {
            data.extra ??= {};
            data.extra[field] = field === "phone" ? value.replaceAll(" ", "") : value;
          }
        }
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
    } else if (out.result === "terms") {
      showIdentityTerms(out);
    } else if (out.result === "profileUpdate") {
      await requiredProfile();
    } else if (out.result === "account") {
      await openAccount();
    } else if (out.result === "consent") {
      lock(false);
      promptConsent(out);
    } else if (out.result === "choices") {
      lock(false);
      choose(out.options);
    } else if (view === "code" || out.error === "FACTOR_EXPIRED") {
      factorMessage("验证未通过或已过期，请重新登录。");
    } else if (out.result === "reviewMail") {
      lock(false);
      connections.mail(out);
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
      byId("newPasskey").hidden = !out.canRegister;
      actions.password[2] = `${rules.join("，")}。`;
      change("password");
    } else if (out.result === "emailVerified") {
      lock(false);
      change("login");
      message("邮箱验证已完成，请使用新邮箱登录。", true);
    } else if (out.result === "changed") {
      lock(false);
      change("login");
      message("密码已设置。请使用新密码登录。");
      status.className = "done";
    } else if (out.result === "invalid" || (view === "confirm" && response.status === 403)) {
      lock(false);
      change("confirm");
      message("验证未完成，请确认是本酒店最新的邮件。请按提示使用通行密钥或重新申请邮件。");
    } else if (out.result === "policy") {
      message("未能设置密码。请检查密码要求，请按提示使用通行密钥或重新申请邮件。");
    } else if (out.result === "letter") {
      message("若信息符合酒店要求，邮件将送到该邮箱。请检查收件箱和垃圾邮件。");
      status.className = "done";
    } else if (out.result === "closed") {
      registrationOpen = false;
      message("酒店暂未开放注册，请返回登录。");
    } else if (out.result === "requirements") {
      message("请检查所填信息。如酒店要求额外资料，请联系管理员。");
    } else if (out.result === "unsupported") {
      message("酒店暂不支持此验证方式。请使用已绑定的通行密钥、邮箱验证或联系管理员。");
    } else if (out.result === "limited") {
      message("请求过于频繁，请稍后再试。");
    } else if (out.result === "rejected") {
      message(
        passwordless
          ? "无法使用无密码登录。请核对邮箱和验证方式。"
          : "登录未成功，请检查邮箱和密码，或选择已设置的通行密钥。",
      );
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
        : "暂时无法完成验证，请重新登录或选择已设置的通行密钥。",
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
let accountMode = false;
let reader;
let edit;
let accountLocked = false;
let timeout;
const accountMessage = (text, good = false) => {
  const status = byId("accountStatus");
  status.textContent = text;
  status.className = good ? "done" : "";
};
let advanced;
const accountView = (name) => {
  if (name !== "tools") advanced?.clear();
  if (name !== "deviceAuthorization") connections.clearDevice();
  else {
    byId("welcome").textContent = "账号与验证方式";
    byId("hint").hidden = true;
  }
  if (name === "directory" || name === "adminReview" || name === "overview") {
    byId("welcome").textContent = name === "overview" ? "账号与验证方式" : "身份管理";
    byId("hint").hidden = name !== "overview";
  }
  if (name !== "directory") resetDirectory();
  for (const section of [
    "directory",
    "tools",
    "deviceAuthorization",
    "adminReview",
    "editProfile",
    "overview",
    "changeAction",
    "challenge",
    "grants",
    "review",
  ]) {
    byId(section).hidden = section !== name;
  }
  for (const input of byId("account").querySelectorAll("input")) input.value = "";
};
const finishAccount = () => {
  clearTimeout(timeout);
  connections.clear();
  reader = undefined;
  edit = undefined;
  accountView("");
  for (const field of [
    "verified",
    "holder",
    "credentials",
    "grantList",
    "grantTarget",
    "changeTitle",
    "accountStatus",
    "adminSummary",
  ]) {
    byId(field).replaceChildren();
  }
  byId("otpTask").onclick = null;
  byId("account").hidden = true;
  byId("regular").hidden = true;
  byId("welcome").textContent = "账号管理已结束";
  byId("hint").hidden = false;
  byId("hint").textContent = "请关闭此窗口并返回客户端。使用酒店服务需要重新登录。";
};
async function accountRequest(payload) {
  let request;
  try {
    request = send("hotel/account", payload);
  } finally {
    // send serializes synchronously. Retain only the non-secret operation
    // description while waiting for the remote identity service.
    if (typeof payload.password !== "boolean") delete payload.password;
    delete payload.otp;
  }
  const r = await request;
  if (!r.ok) throw Error(String(r.status));
  return await r.json();
}
async function refreshAccount(notice = "") {
  const data = await accountRequest({ action: "view" });
  if (data.result !== "profile") throw Error();
  reader = data;
  byId("identityAdmin").hidden = !data.operator;
  byId("linkProvider").hidden = data.linked;
  byId("openAdmin").hidden = !data.verifiedFactor;
  byId("openAdvanced").hidden = !data.operator || !data.verifiedFactor;
  byId("needFactor").hidden = data.verifiedFactor;
  edit = undefined;
  const who = [data.family, data.given].filter(Boolean).join("");
  byId("holder").textContent = who || "旅者";
  byId("editSecret").hidden = !data.canChangePassword;
  byId("convert").hidden = !data.canConvert;
  byId("verified").textContent = `${data.email} · ${data.verified ? "已验证" : "未验证"}`;
  byId("otpDescription").textContent = data.otp
    ? "已启用"
    : data.otpAvailable
      ? "未启用"
      : "酒店未开放";
  byId("otpTask").hidden = !data.otpAvailable;
  byId("otpTask").textContent = data.otp ? "移除邮箱验证" : "绑定邮箱验证";
  byId("otpTask").onclick = () =>
    prepare(data.otp ? "removeEmail" : "email", byId("otpTask").textContent);
  const keys = byId("credentials");
  keys.replaceChildren();
  if (!data.keys.length) keys.textContent = "尚未添加通行密钥";
  for (const name of data.keys) {
    const div = document.createElement("div");
    const title = document.createElement("bdi");
    const remove = document.createElement("button");
    div.className = "row";
    remove.className = "link";
    remove.type = "button";
    remove.textContent = "移除";
    title.textContent = name;
    remove.setAttribute("aria-label", `移除通行密钥 ${name}`);
    remove.onclick = () => prepare("removeKey", `移除通行密钥“${name}”`, name);
    if (data.protected.includes(name)) {
      div.append(title, document.createTextNode("保留此密钥以便登录"));
    } else div.append(title, remove);
    keys.append(div);
  }
  accountView("overview");
  accountMessage(notice, true);
  clearTimeout(timeout);
  timeout = setTimeout(finishAccount, data.remaining * 1000);
}
async function inAccount(work) {
  if (accountLocked) return;
  accountLocked = true;
  accountMessage("正在核验…", true);
  const controls = Array.from(byId("account").querySelectorAll("button,input,textarea,select"))
    .filter((node) => !node.disabled);
  for (const element of controls) element.disabled = true;
  try {
    await work();
  } catch (e) {
    edit = undefined;
    accountView(reader ? "overview" : "");
    accountMessage(
      e.message === "404"
        ? "当前实例未提供此功能或指定记录不存在。"
        : e.message === "429"
          ? "操作频繁，请稍后重试。"
        : "未能确认操作。请刷新核对账号状态，必要时重新登录。",
    );
  } finally {
    accountLocked = false;
    for (const element of controls) element.disabled = false;
  }
}
async function openAccount() {
  lock(false);
  clearSecrets();
  forget();
  email.value = "";
  byId("regular").hidden = true;
  byId("account").hidden = false;
  byId("welcome").textContent = "账号与验证方式";
  byId("hint").hidden = false;
  byId("hint").textContent = "本次仅管理登录身份。验证窗口到期后请重新登录。";
  document.title = "账号与验证方式 · 白日梦酒店";
  await inAccount(() => refreshAccount());
}
async function editProfile(password) {
  const state = await accountRequest({ action: "edit", password });
  if (state.result !== "edit") throw Error();
  accountView("editProfile");
  edit = { id: state.id, password };
  byId("profileNames").hidden = password;
  byId("profilePassword").hidden = !password;
  byId("profileTitle").textContent = password ? "修改密码" : "编辑姓名";
  byId("profileCommit").textContent = password ? "确认修改密码" : "保存姓名";
  if (!password) {
    byId("identityFamily").value = state.family || "";
    byId("identityGiven").value = state.given || "";
  }
  accountMessage("请在两分钟内完成。", true);
  byId(password ? "profileCurrent" : "identityFamily").focus();
}
byId("editIdentity").onclick = () => inAccount(() => editProfile(false));
byId("editSecret").onclick = () => inAccount(() => editProfile(true));
byId("profileCommit").onclick = () => {
  const payload = { action: "save", id: edit.id };
  if (edit.password) {
    const current = byId("profileCurrent").value;
    const next = byId("profileNew").value;
    if (!current || !next || current === next) {
      accountMessage("请输入当前密码和不同的新密码。");
      return;
    }
    if (next !== byId("profileAgain").value) {
      accountMessage("两次输入的新密码不一致。");
      return;
    }
    payload.password = { current, new: next };
    for (const field of byId("profilePassword").querySelectorAll("input")) field.value = "";
  } else {
    const given = byId("identityGiven").value.trim();
    const family = byId("identityFamily").value.trim();
    if ([given, family].some((v) => Array.from(v).length > 32)) {
      accountMessage("姓氏和名字分别最多 32 个字符。");
      return;
    }
    payload.names = { given, family };
  }
  void inAccount(async () => {
    let r;
    try {
      r = await accountRequest(payload);
    } catch (e) {
      accountView("overview");
      accountMessage(
        e.message === "429"
          ? "操作频繁，请稍后重新核对。"
          : !payload.names
            ? "未确认密码修改成功。请核对当前密码、酒店密码规则及会话状态，再重新登录。"
            : "请刷新并核对姓名和酒店要求，资料可能已变更。",
      );
      edit = undefined;
      return;
    }
    if (r.result === "passwordChanged") {
      finishAccount();
      byId("hint").textContent = "密码已修改。请关闭此窗口，下次登录时使用新密码。";
      return;
    }
    if (r.result !== "saved") throw Error();
    try {
      await refreshAccount("姓名已更新。");
    } catch {
      finishAccount();
      byId("hint").textContent = "姓名已更新。请关闭此窗口，重新登录后核对。";
    }
  });
};
const needsPassword = () => !reader.keys.length && !reader.otp;
function prepare(task, label, name) {
  if (accountLocked) return;
  edit = { task, name };
  accountView("changeAction");
  byId("changeTitle").textContent = label;
  byId("nameField").hidden = task !== "passkey";
  byId("confirmMode").hidden = task !== "convert";
  byId("checkField").hidden = !needsPassword();
  byId("authorizeChange").textContent = task.startsWith("remove") ? "验证并移除" : "验证并添加";
  byId("consequence").textContent = task.startsWith("remove")
    ? "移除后将不能再用它登录。请确认仍有其他可用的登录方式。"
    : "为保护账号，需要再次确认是你本人。";
  accountMessage("");
  if (task === "convert") {
    byId("authorizeChange").textContent = "验证通行密钥并停用密码";
    byId("consequence").textContent =
      "这会删除原有登录密码。以后需要使用通行密钥，丢失密钥可能导致无法登录。请先为其他可信设备准备备用密钥。";
    byId("modeWord").focus();
  } else if (task === "passkey") byId("labelKey").focus();
  else if (needsPassword()) byId("checkPassword").focus();
}
async function enrollKey(options) {
  if (!window.isSecureContext || !navigator.credentials) throw Error();
  const publicKey = {
    ...options,
    challenge: bytesOf(options.challenge),
    user: { ...options.user, id: bytesOf(options.user.id) },
  };
  if (options.excludeCredentials)
    publicKey.excludeCredentials = options.excludeCredentials.map((v) => ({
      ...v,
      id: bytesOf(v.id),
    }));
  activeCredential = new AbortController();
  const key = await navigator.credentials.create({ publicKey, signal: activeCredential.signal });
  if (!key || key.type !== "public-key") throw Error();
  return {
    id: key.id,
    rawId: encoded(key.rawId),
    type: key.type,
    extensions: key.getClientExtensionResults(),
    response: {
      clientDataJSON: encoded(key.response.clientDataJSON),
      attestationObject: encoded(key.response.attestationObject),
    },
  };
}
async function recoveryPasskey(enroll) {
  if (busy || view !== "password") return;
  const name = byId("newKeyName").value.trim();
  if (enroll && !name) {
    message("请先填写通行密钥名称。");
    return;
  }
  clearSecrets();
  lock(true);
  try {
    const start = await send("hotel/recovery", enroll ? { action: "register", name } : { action: "verify" });
    const state = await start.json();
    if (!start.ok || state.result !== (enroll ? "registerKey" : "confirmKey")) throw Error();
    if (enroll) {
      state.options.authenticatorSelection = {
        ...state.options.authenticatorSelection,
        userVerification: "required",
      };
    }
    message("请在系统窗口完成验证。", true);
    const credential = enroll ? await enrollKey(state.options) : await requestKey(state.options, 90);
    const finish = await send("hotel/recovery", { action: "finish", ticket: state.ticket, credential });
    const answer = await finish.json();
    if (!finish.ok) throw Error();
    if (answer.result === "enrolled") {
      lock(false);
      change("login");
      message("通行密钥已登记。请选择“使用无密码账号”完成登录。", true);
    } else if (answer.result === "confirmed") {
      message("已验证通行密钥。现在请输入新密码。", true);
    } else throw Error();
  } catch {
    message(enroll
      ? "未完成密钥注册。请核对新账号邮件和系统验证器。"
      : "通行密钥验证未完成。请检查重置邮件和验证器后重试。");
  } finally {
    lock(false);
  }
}
byId("registerPasskey").onclick = () => recoveryPasskey(true);
byId("recoverPasskey").onclick = () => recoveryPasskey(false);

async function nextStep(res) {
  if (res.result === "converted") {
    finishAccount();
    byId("hint").textContent = "原有密码已停用。请关闭此窗口，下次登录时选择“使用无密码账号”。";
    return;
  }
  if (["removed", "attached"].includes(res.result)) {
    await refreshAccount(res.result === "removed" ? "验证方式已移除。" : "验证方式已添加。");
    return;
  }
  if (["registerEmail", "confirmEmail"].includes(res.result)) {
    edit = { id: res.id };
    accountView("challenge");
    accountMessage(
      res.result === "confirmEmail"
        ? "请用邮箱验证码确认操作。"
        : "请查收邮件，输入验证码完成绑定。",
      true,
    );
    return;
  }
  if (!["registerKey", "confirmKey"].includes(res.result)) throw Error();
  accountMessage("请在系统窗口中确认。", true);
  if (edit?.task === "convert" && res.result === "confirmKey")
    res.options.userVerification = "required";
  const assertion =
    res.result === "registerKey" ? await enrollKey(res.options) : await requestKey(res.options, 90);
  const result = await accountRequest({ action: "continue", id: res.id, assertion });
  if (result.result === "confirmKey") throw Error();
  await nextStep(result);
}
byId("convert").onclick = () => prepare("convert", "改为仅用通行密钥");
byId("keyTask").onclick = () => prepare("passkey", "添加通行密钥");
byId("authorizeChange").onclick = () => {
  const name =
    edit.task === "passkey"
      ? byId("labelKey").value.trim()
      : edit.task === "convert"
        ? byId("modeWord").value.trim()
        : edit.name;
  if (edit.task === "convert" && name !== "停用密码") {
    accountMessage("请输入“停用密码”后再确认。");
    return;
  }
  if (edit.task === "passkey" && !name) {
    accountMessage("请输入通行密钥名称。");
    return;
  }
  const password = needsPassword() ? byId("checkPassword").value : undefined;
  byId("checkPassword").value = "";
  if (needsPassword() && !password) {
    accountMessage("请再次输入账号密码。");
    return;
  }
  const request = { action: "begin", name, task: edit.task, password };
  void inAccount(async () => nextStep(await accountRequest(request)));
};
byId("confirmEmail").onclick = () => {
  const otp = byId("checkCode").value.replace(/\s/g, "");
  byId("checkCode").value = "";
  if (!/^\d{6,8}$/.test(otp)) {
    accountMessage("请输入完整的邮箱验证码。");
    return;
  }
  void inAccount(async () =>
    nextStep(await accountRequest({ action: "continue", id: edit.id, otp })),
  );
};
function describeGrant(item) {
  const line = document.createElement("div");
  const device = item.kind === "device";
  const title = document.createElement("strong");
  title.textContent = `${device ? "登录设备" : "应用授权"} · ${item.name || item.client}`;
  line.append(title);
  const details = [item.client];
  if (item.resource) details.push(`资源 ${item.resource}`);
  if (item.scopes?.length) details.push(`授权范围 ${item.scopes.join("、")}`);
  const date = device ? item.created : item.updated;
  if (date)
    details.push(`${device ? "登记" : "更新"}于 ${new Date(date * 1000).toLocaleString("zh-CN")}`);
  for (const detail of details) {
    const field = document.createElement("div");
    field.textContent = detail;
    line.append(field);
  }
  return line;
}
async function showGrants() {
  const data = await accountRequest({ action: "access" });
  if (data.result !== "access") throw Error();
  edit = undefined;
  const list = byId("grantList");
  list.replaceChildren();
  if (!data.items.length) list.textContent = "尚无应用授权和登录设备。";
  for (const item of data.items) {
    const row = describeGrant(item);
    const select = document.createElement("button");
    select.className = "link";
    select.type = "button";
    select.textContent = item.kind === "device" ? "撤销设备续期" : "撤销授权";
    select.setAttribute("aria-label", `${select.textContent} ${item.name || item.client}`);
    select.onclick = () => {
      if (accountLocked) return;
      accountView("review");
      accountMessage("");
      edit = { id: item.id };
      byId("grantTarget").replaceChildren(describeGrant(item));
      byId("impact").textContent =
        item.kind === "device"
          ? "撤销后，此设备无法再用现有刷新令牌续期。已签发的访问令牌可能持续有效至到期。"
          : "撤销后，相关应用需要重新取得授权。已签发的访问令牌可能持续有效至到期。";
      byId("impact").textContent += " 撤销成功后，本次账号管理将结束。";
      byId("cancelRevoke").focus();
    };
    row.append(select);
    list.append(row);
  }
  accountView("grants");
  accountMessage("", true);
}
byId("openGrants").onclick = () => inAccount(() => showGrants());
byId("cancelRevoke").onclick = () => inAccount(() => showGrants());
byId("revoke").onclick = () =>
  inAccount(async () => {
    const answer = await accountRequest({ action: "revoke", id: edit.id });
    if (answer.result !== "revoked") throw Error();
    finishAccount();
    byId("hint").textContent = "撤销成功。本次账号管理已结束，请关闭此窗口。";
  });
const directoryLabels = {
  users: "用户",
  groups: "用户组",
  roles: "角色",
  sessions: "会话",
  clients: "客户端",
  scopes: "授权范围",
};
const child = (root, tag, value, style) => {
  const x = document.createElement(tag);
  if (style) x.className = style;
  x.textContent = value;
  root.append(x);
  return x;
};
const adminButton = (root, label, onClick) => {
  const button = child(root, "button", label, "link");
  button.type = "button";
  button.onclick = () => void inAccount(onClick);
  return button;
};
const stamp = (seconds) =>
  seconds
    ? new Date(seconds * 1000).toLocaleString("zh-CN", { dateStyle: "medium", timeStyle: "short" })
    : "无记录";
let directoryRows = [];
function resetDirectory() {
  directoryRows = [];
  byId("adminCancel").onclick = null;
  for (const name of [
    "directoryList",
    "directoryOptions",
    "pageControls",
    "adminSummary",
    "directoryTitle",
    "adminNav",
    "directoryCount",
  ])
    byId(name).replaceChildren();
  byId("directorySearch").value = "";
}
function directoryList() {
  const q = byId("directorySearch").value.trim().toLocaleLowerCase();
  const box = byId("directoryList");
  box.replaceChildren();
  const items = directoryRows.filter((item) => item.search.includes(q));
  byId("directoryCount").textContent = `${items.length} 条`;
  if (!items.length) child(box, "p", q ? "本页没有匹配项。" : "这里还没有记录。");
  for (const row of items) box.append(row.node);
}
function buildRow(section, item) {
  const node = document.createElement("div");
  node.className = "directoryEntry";
  const body = document.createElement("div");
  node.append(body);
  child(body, "bdi", item.label);
  const note = (value) => child(body, "div", value, "directoryNote");
  if (section === "users") {
    note([item.family, item.given].filter(Boolean).join("") || "未设置姓名");
    note(`最近登录  ${stamp(item.lastLogin)}`);
  }
  if (section === "clients") {
    if (item.client !== item.label) note(item.client);
    note(`${item.confidential ? "机密客户端" : "公共客户端"} · ${item.enabled ? "启用" : "停用"}`);
  }
  if (section === "sessions") {
    note(`${item.own ? "本人 · " : ""}${item.mfa ? "已完成多因素验证" : "未完成多因素验证"}`);
    note(`最近使用  ${stamp(item.seen)} · 到期  ${stamp(item.end)}`);
    if (item.id) adminButton(node, "结束会话", () => previewAdmin({ section, id: item.id }));
  }
  if (section === "groups" || section === "roles") {
    adminButton(node, "查看成员", () => openDirectory(section, item));
  }
  return { node, search: body.textContent.toLocaleLowerCase() };
}
async function openDirectory(section, member, notice = "", cursor = undefined) {
  const data = await accountRequest(
    cursor
      ? { action: "page", id: cursor }
      : member
        ? { action: "members", id: member.id }
        : { action: "directory", section },
  );
  if (data.result !== "directory") throw Error();
  accountView("directory");
  resetDirectory();
  edit = undefined;
  const nav = byId("adminNav");
  for (const [value, title] of Object.entries(directoryLabels)) {
    const button = adminButton(nav, title, () => openDirectory(value));
    if (value === section) button.setAttribute("aria-current", "page");
  }
  const header = byId("directoryTitle");
  header.textContent = member ? `${member.label} 的成员` : directoryLabels[section];
  const pages = byId("pageControls");
  pages.hidden = !(data.previous || data.next);
  if (data.previous)
    adminButton(pages, "上一页", () => openDirectory(section, undefined, "", data.previous));
  child(pages, "span", `第 ${data.number} 页`);
  if (data.next)
    adminButton(pages, "下一页", () => openDirectory(section, undefined, "", data.next));
  const tools = byId("directoryOptions");
  if (member) {
    adminButton(tools, `返回${directoryLabels[section]}`, () => openDirectory(section));
  } else if (["groups", "roles"].includes(section)) {
    const label = child(tools, "label", `新${directoryLabels[section]}名称`);
    label.htmlFor = "directoryName";
    const line = child(tools, "div", "", "row");
    const input = child(line, "input", "");
    input.id = "directoryName";
    input.autocomplete = "off";
    input.maxLength = 64;
    input.placeholder = "例如 hotel-team";
    const note = child(
      tools,
      "div",
      "2 至 64 位，可用英文字母、数字、下划线和短横线。",
      "directoryNote",
    );
    note.id = "directoryRules";
    input.setAttribute("aria-describedby", note.id);
    adminButton(line, "预览创建", async () => {
      const name = input.value.trim();
      if (!/^[a-zA-Z0-9_-]{2,64}$/.test(name) || /^rauthy/i.test(name)) {
        accountMessage("请检查名称格式，不能使用 Rauthy 保留的前缀。");
        return;
      }
      await previewAdmin({ section, name });
    });
  }
  directoryRows = data.items.map((row) => buildRow(data.section, row));
  directoryList();
  accountMessage(notice, true);
  header.focus();
}
async function previewAdmin(input) {
  const answer = await accountRequest({ action: "plan", ...input });
  if (answer.result !== "review") throw Error();
  resetDirectory();
  accountView("adminReview");
  edit = { id: answer.id };
  const end = answer.section === "sessions";
  const label = end ? "结束身份会话" : `创建${directoryLabels[answer.section]}`;
  const summary = byId("adminSummary");
  child(summary, "h2", label);
  child(summary, "bdi", answer.label);
  if (end) child(summary, "p", `最近使用  ${stamp(answer.seen)}`);
  child(
    summary,
    "p",
    end
      ? "仅结束此身份会话。相关设备可能需要重新登录，其他会话和已签发的访问令牌可能仍有效。"
      : "名称将出现在身份目录。创建后没有成员。请确认与客户端或外部目录已有的权限规则不会冲突。",
  );
  byId("adminCommit").textContent = `确认${label}`;
  byId("adminCancel").onclick = () => inAccount(() => openDirectory(answer.section));
  byId("adminCancel").focus();
  accountMessage("请在一分钟内确认。", true);
}
byId("adminCommit").onclick = () =>
  inAccount(async () => {
    const r = await accountRequest({ action: "apply", id: edit.id });
    if (r.result !== "applied") throw Error();
    edit = undefined;
    try {
      await openDirectory(r.section, undefined, "操作已完成。");
    } catch {
      resetDirectory();
      accountView("overview");
      accountMessage("身份服务已确认操作。列表暂时无法刷新，请稍后重新进入核对。", true);
    }
  });
byId("directorySearch").oninput = directoryList;
byId("openAdmin").onclick = () => inAccount(() => openDirectory("users"));
advanced = identityTools({
  host: byId("tools"),
  view: accountView,
  post: accountRequest,
  send,
  run: inAccount,
  report: accountMessage,
  close: finishAccount,
});
byId("openAdvanced").onclick = () => inAccount(() => advanced.open("admin"));
byId("openPersonal").onclick = () => inAccount(() => advanced.open("user"));
window.addEventListener("pagehide", () => advanced.clear());

byId("refreshAccount").onclick = () => inAccount(() => refreshAccount());
byId("endAccount").onclick = () =>
  inAccount(async () => {
    const answer = await accountRequest({ action: "end" });
    finishAccount();
    if (answer.result === "closedLocally")
      byId("hint").textContent = "本窗口已结束。身份服务暂未确认退出，请稍后核对身份会话。";
  });
function setManagement(value) {
  accountMode = value;
  byId("manage").textContent = accountMode ? "返回旅者登录" : "账号与验证方式";
  actions.login = accountMode
    ? ["管理登录身份", "验证身份", "只管理账号，本次不会登录客户端。"]
    : ["欢迎回来，旅者", "登录", ""];
}
byId("manage").onclick = () => {
  setManagement(!accountMode);
  change("login");
};

const connections = identityConnections({
  byId, send, proof, signal,
  prepare() {
    if (busy || accountLocked) return false;
    clearSecrets();
    forget();
    return true;
  },
  selection() {
    if (accountMode) return { manage: true };
    return visit ? { preset: initialPreset, cloudAllowed: selectedCloudAllowed() } : {};
  },
  async complete(out, status, manage) {
    if (out.result === "linked" || out.result === "account") {
      await openAccount();
      if (out.result === "linked" && reader) accountMessage("已核对并绑定外部身份。", true);
      return;
    }
    if (status === 202 && out.result === "return") return follow(out);
    if (out.result === "profileUpdate") return requiredProfile();
    if (!["choices", "terms"].includes(out.result)) throw Error();
    entryReady = true;
    submit.disabled = false;
    setManagement(manage);
    byId("regular").hidden = false;
    if (out.result === "terms") return showIdentityTerms(out);
    choose(out.options);
  },
  mailDone(revoke) {
    byId("regular").hidden = false;
    change("login");
    message(revoke
      ? "已提交撤销请求。身份服务没有返回可核验的结果，请另行检查会话，修改密码并联系管理员。"
      : "已取消撤销请求。");
  },
  refresh: refreshAccount,
  run: inAccount,
  account: accountRequest,
  view: accountView,
  report: accountMessage,
});
