// Runs only on the identity origin. Rauthy owns the fields and all challenges.
// No client bridge, credentials, persistent drafts or arbitrary return URLs.
import { mount as phoneScene } from "./mobile.mjs";
import { mount as desktopScene } from "./desktop.mjs";

const params = new URLSearchParams(location.search);
const client = params.get("client_id");
const mobile =
  /Android|iPhone|iPad|iPod/i.test(navigator.userAgent) ||
  (navigator.maxTouchPoints > 1 && /Macintosh/.test(navigator.userAgent));
function cancelTarget() {
  if (
    client === "daydream-native" &&
    location.protocol === "http:" &&
    location.hostname === "127.0.0.1" &&
    location.port
  )
    return new URL("/oauth/callback?error=access_denied", location.origin);
  if (client !== "daydream-web" || !params.has("state")) return null;
  const platform = document.querySelector("meta[name=hotel-platform]")?.content || location.origin;
  const target = new URL("/api/v1/auth/oidc/callback", platform);
  if (target.href !== params.get("redirect_uri")) return null;
  target.search = new URLSearchParams({ state: params.get("state"), error: "access_denied" });
  return target;
}
const cancel = cancelTarget();
let leaving = false;
function back() {
  if (leaving) return;
  const card = document.querySelector(".identity-card");
  if (!card) return;
  const pass = card.querySelector("input[name=password]");
  const email = card.querySelector("input[type=email]");
  if (
    pass &&
    email &&
    !email.disabled &&
    !email.readOnly &&
    !card.querySelector("[data-isloading=true]")
  ) {
    // Rauthy returns to its identifier step on an actual identifier edit.
    pass.value = "";
    pass.dispatchEvent(new Event("input", { bubbles: true }));
    const address = email.value;
    email.value = "";
    email.dispatchEvent(new Event("input", { bubbles: true }));
    setTimeout(() => {
      if (!email.isConnected || leaving || email.value) return;
      email.value = address;
      email.dispatchEvent(new Event("input", { bubbles: true }));
      email.focus({ preventScroll: true });
    }, 60);
  } else if (cancel) {
    leaving = true;
    location.replace(cancel.href);
  }
}
function node(tag, cls, label) {
  const el = document.createElement(tag);
  el.className = cls;
  if (label) el.textContent = label;
  return el;
}
function tools(root) {
  const btn = node("button", "gate-motion");
  btn.type = "button";
  function update() {
    const still = root.dataset.still === "true";
    btn.setAttribute("aria-label", still ? "继续动效" : "暂停动效");
    btn.dataset.paused = String(still);
  }
  btn.onclick = () => {
    root.dataset.still = String(root.dataset.still !== "true");
    update();
  };
  update();
  return btn;
}
function desktop(root, column, previous, steps, caption) {
  root.classList.add("gate-desktop");
  const brand = node("header", "gate-brand");
  const logo = node("img", "");
  logo.alt = "";
  logo.src = new URL("../icon.svg", import.meta.url).href;
  const name = node("div", "");
  name.append(node("h1", "", "Daydream Hotel"), node("p", "", "白日梦酒店"));
  brand.append(logo, name, tools(root));
  const title = node("div", "desk-caption");
  title.append(caption, previous);
  const path = node("div", "desk-path");
  path.append(steps);
  column.prepend(brand, path, title);
  return desktopScene(root);
}
function phone(root, column, previous, steps, caption) {
  root.classList.add("gate-mobile");
  const brand = node("header", "gate-brand");
  const heading = node("h1", "");
  heading.append(node("i", ""), "白日梦酒店", node("i", ""));
  brand.append(heading, node("p", "", "Daydream Hotel"));
  const path = node("div", "phone-switch");
  path.append(steps, caption);
  column.prepend(brand, path);
  root.append(previous, tools(root));
  return phoneScene(root);
}
let active;
function enhance(card) {
  const root = card.closest("main.public-page");
  const column = card.closest(".page-column");
  if (!root || !column) return;
  root.classList.add("moon-gate");
  card.classList.add("identity-card");
  const previous = node("button", "identity-back", "上一步");
  previous.type = "button";
  previous.addEventListener("click", back);
  const steps = node("ol", "identity-steps");
  const caption = node("h2", "gate-caption");
  for (const t of ["服务器", "邮箱", "密码"]) steps.append(node("li", "", t));
  steps.setAttribute("aria-label", "登录步骤");
  const cleanup = (mobile ? phone : desktop)(root, column, previous, steps, caption);
  function sync() {
    const password = card.querySelector("input[name=password]");
    const email = card.querySelector("input[type=email]");
    const standard = !!email && !!card.querySelector("form button[type=submit]");
    previous.hidden = !cancel && !password;
    const stage = password ? 2 : 1;
    for (const [i, s] of [...steps.children].entries()) {
      if (i === stage) s.setAttribute("aria-current", "step");
      else s.removeAttribute("aria-current");
    }
    steps.hidden = !standard;
    const label = standard ? (password ? "输入密码" : "验证邮箱") : "身份验证";
    if (caption.textContent !== label) caption.textContent = label;
    card.classList.toggle("password-step", !!password && standard);
    card.classList.toggle("standard-step", standard);
    const message = card.querySelector(".errMsg");
    if (message) {
      message.setAttribute("role", "alert");
      message.id = "hotel-auth-error";
      password?.setAttribute("aria-describedby", message.id);
    } else if (password?.getAttribute("aria-describedby") === "hotel-auth-error")
      password.removeAttribute("aria-describedby");
    const field = email?.closest(".admin-input-field");
    const error = field?.querySelector(".error");
    if (error) {
      error.id = "hotel-email-error";
      email.setAttribute("aria-describedby", error.id);
      error.setAttribute("role", "alert");
    } else if (email?.getAttribute("aria-describedby") === "hotel-email-error")
      email.removeAttribute("aria-describedby");
    if (password && standard) {
      const label = card.querySelector(".admin-password-field label");
      if (label) {
        if (!password.id) password.id = "hotel-password";
        label.htmlFor = password.id;
      }
    }
  }
  sync();
  return {
    card,
    sync,
    close() {
      cleanup();
      root.classList.remove("moon-gate", "gate-mobile", "gate-desktop");
      previous.remove();
      column
        .querySelectorAll(
          ":scope>.gate-brand,:scope>.desk-caption,:scope>.desk-path,:scope>.phone-switch",
        )
        .forEach((el) => el.remove());
      root.querySelector(":scope>.gate-motion")?.remove();
    },
  };
}
function refresh() {
  const card = document.querySelector("main.public-page .public-card.login-card");
  if (active?.card !== card) {
    active?.close();
    active = card ? enhance(card) : null;
  }
  active?.sync();
}
if (client === "daydream-native" || client === "daydream-web") {
  document.addEventListener("keydown", (e) => {
    if (
      e.key === "Escape" &&
      !e.isComposing &&
      !e.defaultPrevented &&
      !Array.from(document.querySelectorAll("dialog[open],[role=listbox]")).some(
        (el) => el.getClientRects().length && getComputedStyle(el).visibility !== "hidden",
      ) &&
      active
    ) {
      e.preventDefault();
      back();
    }
  });
  window.addEventListener("hotel-back", (e) => {
    if (active && cancel) {
      e.preventDefault();
      back();
    }
  });
  new MutationObserver(refresh).observe(document.body, { subtree: true, childList: true });
  refresh();
}
