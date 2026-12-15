import type { InviteRegistration } from "@daydream/contracts";
import { Input } from "@daydream/ui";
import { Button, Field, Tab, TabList } from "@fluentui/react-components";
import { ArrowLeftRegular, ArrowRightRegular, KeyRegular } from "@fluentui/react-icons";
import { type ReactNode, useEffect, useRef, useState } from "react";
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
      <section className="moon-panel" aria-label="Daydream Hotel">
        <div className="moon-heading">
          <img src="./icons/icon.svg" width="58" height="58" alt="" />
          <div>
            <h1>Daydream Hotel</h1>
            <p>眠月旅馆</p>
          </div>
          <svg aria-hidden="true" className="moon-stars" viewBox="0 0 60 52">
            <g className="letter-thread" strokeWidth=".85" fill="none">
              <path d="M5 33L24 26L43 9L51 28L24 26L31 45" strokeDasharray="2 3" />
              <circle cx="24" cy="26" r="8" />
            </g>
            <g className="letter-ink">
              <circle cx="5" cy="33" r="2" />
              <circle cx="51" cy="28" r="1.8" />
              <circle cx="31" cy="45" r="1.6" />
              <path d="M24 13Q25 25 35 26Q25 27 24 39Q23 27 13 26Q23 25 24 13Z" />
            </g>
            <path
              d="M43 0Q44 8 51 9Q44 10 43 18Q42 10 35 9Q42 8 43 0Z"
              className="letter-starlight"
            />
          </svg>
        </div>
        {children}
      </section>
    </main>
  );
}

type EntryProps = {
  scope?: number;
  register: boolean;
  change: (v: boolean) => void;
  busy: boolean;
  canSubmit: boolean;
  inviteAvailable: boolean;
  submit: (form: HTMLFormElement) => void;
  address: ReactNode;
  advanced?: ReactNode;
  primary?: string;
};
export function EntryForm({
  scope,
  register,
  change,
  busy,
  canSubmit,
  inviteAvailable,
  submit,
  address,
  advanced,
  primary,
}: EntryProps) {
  const [step, setStep] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  const [lastScope, setLastScope] = useState(scope);
  if (lastScope !== scope) {
    setLastScope(scope);
    setStep(0);
  }
  const stage = register ? step : 0;
  useEffect(() => {
    if (!register) setStep(0);
  }, [register]);
  function go(next: number) {
    setStep(next);
    requestAnimationFrame(() =>
      form.current
        ?.querySelector<HTMLInputElement>("[data-fields]:not([hidden]) input")
        ?.focus({ preventScroll: true }),
    );
  }
  return (
    <>
      {inviteAvailable && (
        <TabList
          className="moon-tabs"
          data-register={register}
          aria-label="账号"
          selectedValue={register ? "register" : "login"}
          onTabSelect={(_, data) => {
            const next = data.value === "register";
            if (next !== register && !busy) {
              setStep(0);
              change(next);
            }
          }}
        >
          <Tab value="login" disabled={busy}>
            已有账号
          </Tab>
          <Tab value="register" disabled={busy}>
            受邀注册
          </Tab>
        </TabList>
      )}
      <form
        id="connection-form"
        ref={form}
        className="moon-form"
        noValidate
        onSubmit={(event) => {
          event.preventDefault();
          if (busy || !canSubmit) return;
          if (register) {
            const inputs = event.currentTarget.querySelectorAll<HTMLInputElement>(
              "[data-fields]:not([hidden]) input",
            );
            for (const input of inputs) if (!input.reportValidity()) return;
            if (stage < 2) {
              go(stage + 1);
              return;
            }
          }
          submit(event.currentTarget);
        }}
      >
        <div className="moon-pair">
          <div className="moon-address" hidden={stage !== 0}>
            {address}
          </div>
          {register ? (
            <SignupFields key={scope} step={stage} busy={busy} />
          ) : (
            <div className="moon-welcome">
              <svg viewBox="0 0 76 68" fill="none" aria-hidden="true">
                <path className="letter-halo" d="M64 32A29 29 0 1 1 6 32A29 29 0 0 1 64 32" />
                <path className="letter-inner" strokeWidth="1.1" d="M7 32L34 10L64 32V52H7Z" />
                <path
                  className="letter-paper"
                  strokeWidth="1.4"
                  d="M13 15Q13 12 17 12H54Q58 12 58 16V47H13Z"
                />
                <path className="letter-moon" d="M37 17A9 9 0 1 0 44 30A10 10 0 0 1 37 17Z" />
                <path
                  d="M7 31L35 45L64 31V53Q64 56 60 56H10Q7 56 7 53Z"
                  className="letter-back"
                  strokeWidth="1.3"
                />
                <path
                  d="M7 54L31 39Q35 36 40 39L64 54Q64 56 60 56H10Q7 56 7 54"
                  className="letter-flap"
                  strokeWidth="1.3"
                />
                <circle cx="36" cy="43" r="6.3" className="letter-wax" />
                <path
                  d="M36 39L37 42L40 43L37 44L36 47L35 44L32 43L35 42Z"
                  className="letter-glow"
                />
                <path
                  className="letter-gold"
                  d="M66 9L68 15L73 17L68 19L66 25L64 19L59 17L64 15Z"
                />
                <circle cx="6" cy="21" r="2" className="letter-dot" />
              </svg>
              <div>
                <h2>欢迎回来</h2>
                <p>在当前窗口继续验证身份。</p>
              </div>
            </div>
          )}
        </div>
        <Button
          type="submit"
          className="moon-action"
          disabled={busy || !canSubmit}
          icon={<ArrowRightRegular />}
          iconPosition="after"
        >
          {register ? (stage === 2 ? "注册并加入" : "下一步") : (primary ?? "登录")}
        </Button>
        <div className="moon-foot">
          {stage > 0 && (
            <Button
              appearance="subtle"
              type="button"
              disabled={busy}
              icon={<ArrowLeftRegular />}
              onClick={() => go(stage - 1)}
            >
              上一步
            </Button>
          )}
          {advanced}
        </div>
      </form>
    </>
  );
}
function SignupFields({ step, busy }: { step: number; busy: boolean }) {
  return (
    <>
      <div className="moon-new" data-fields="" hidden={step !== 0}>
        <Field label="邀请码" required>
          <Input
            name="invite"
            type="password"
            autoComplete="off"
            disabled={busy}
            placeholder="43 位一次性邀请码"
            pattern="[A-Za-z0-9_\-]{43}"
            minLength={43}
            maxLength={43}
            required
            contentBefore={<KeyRegular />}
          />
        </Field>
        <span className="moon-count">1 / 3</span>
      </div>
      <div className="moon-new" data-fields="" hidden={step !== 1}>
        <Field label="用户名" required>
          <Input
            name="username"
            autoComplete="username"
            disabled={busy}
            required
            pattern="[A-Za-z0-9_\-]{2,32}"
            placeholder="2–32 位字母、数字、_ 或 -"
          />
        </Field>
        <span className="moon-count">2 / 3</span>
        <Field label="登录邮箱" required>
          <Input
            name="email"
            autoComplete="email"
            disabled={busy}
            required
            type="email"
            maxLength={120}
            placeholder="name@example.com"
          />
        </Field>
      </div>
      <div className="moon-new" data-fields="" hidden={step !== 2}>
        <Field label="设置密码" required>
          <Input
            name="password"
            type="password"
            autoComplete="new-password"
            disabled={busy}
            required
            placeholder="15–128 个字符"
          />
        </Field>
        <span className="moon-count">3 / 3</span>
        <Field label="确认密码" required>
          <Input
            name="confirm"
            type="password"
            autoComplete="new-password"
            disabled={busy}
            required
            placeholder="再输入一次新密码"
          />
        </Field>
      </div>
    </>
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
