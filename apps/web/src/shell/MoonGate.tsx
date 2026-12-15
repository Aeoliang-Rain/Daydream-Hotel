import type { InviteRegistration } from "@daydream/contracts";
import { type ReactNode, useEffect, useRef } from "react";
import "../../../../deploy/rauthy/entry.css";

export function MoonGate({ children }: { children: ReactNode }) {
  const scene = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const root = scene.current;
    if (!root || typeof matchMedia !== "function") return;
    const reduce = matchMedia("(prefers-reduced-motion: reduce)");
    let frame = 0;
    let x = 0;
    let y = 0;
    const move = (event: PointerEvent) => {
      if (event.pointerType !== "mouse" || reduce.matches) return;
      x = event.clientX / innerWidth - 0.5;
      y = event.clientY / innerHeight - 0.5;
      if (!frame)
        frame = requestAnimationFrame(() => {
          frame = 0;
          root.dataset.orbit = x < -0.16 ? "left" : x > 0.16 ? "right" : "center";
          root.dataset.tilt = y < -0.16 ? "up" : y > 0.16 ? "down" : "center";
        });
    };
    window.addEventListener("pointermove", move);
    return () => {
      window.removeEventListener("pointermove", move);
      cancelAnimationFrame(frame);
    };
  }, []);
  return (
    <main className="moon-gate">
      <div ref={scene} className="moon-view" aria-hidden="true">
        <div className="moon-world">
          <i />
          <b />
          <span />
        </div>
      </div>
      <div className="moon-wordmark" aria-hidden="true">
        Daydream Hotel
      </div>
      <section className="moon-panel" aria-label="Daydream Hotel">
        <div className="moon-heading">
          <img src="./icons/icon.svg" width="58" height="58" alt="" />
          <div>
            <h1>Daydream Hotel</h1>
            <p>眠月旅馆</p>
          </div>
        </div>
        {children}
      </section>
    </main>
  );
}
export function EntryTabs({
  register,
  change,
  busy,
}: { register: boolean; change: (active: boolean) => void; busy: boolean }) {
  return (
    <div className="moon-tabs">
      <button type="button" disabled={busy} aria-pressed={!register} onClick={() => change(false)}>
        已有账号
      </button>
      <button type="button" disabled={busy} aria-pressed={register} onClick={() => change(true)}>
        受邀注册
      </button>
    </div>
  );
}
export function SignupFields() {
  return (
    <div className="moon-signup">
      <label>
        邀请码
        <input
          name="invite"
          type="password"
          autoComplete="off"
          placeholder="管理员提供的 43 位一次性邀请码"
          required
          maxLength={43}
          minLength={43}
        />
      </label>
      <label>
        用户名
        <input
          name="username"
          autoComplete="username"
          required
          pattern="[A-Za-z0-9_\-]{2,32}"
          placeholder="2–32 位字母、数字、_ 或 -"
        />
      </label>
      <label>
        登录邮箱
        <input
          name="email"
          type="email"
          autoComplete="email"
          placeholder="name@example.com"
          required
          maxLength={120}
        />
      </label>
      <label>
        设置密码
        <input
          name="password"
          type="password"
          autoComplete="new-password"
          required
          placeholder="15–128 个字符"
        />
      </label>
      <label>
        确认密码
        <input
          name="confirm"
          type="password"
          autoComplete="new-password"
          required
          placeholder="再输入一次新密码"
        />
      </label>
    </div>
  );
}
export function registrationFrom(form: HTMLFormElement): InviteRegistration {
  const data = new FormData(form);
  const get = (key: string) => String(data.get(key) ?? "");
  const password = get("password");
  if (password !== get("confirm")) throw Error("PASSWORD_MISMATCH");
  if (Array.from(password).length < 15 || Array.from(password).length > 128)
    throw Error("VALIDATION_FAILED");
  return {
    invite: get("invite").trim(),
    username: get("username").trim(),
    email: get("email").trim(),
    password,
  };
}
export function EntryStatus({ children }: { children: ReactNode }) {
  return (
    <output className="moon-status">
      <span />
      {children}
    </output>
  );
}
