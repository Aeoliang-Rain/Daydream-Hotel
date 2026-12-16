import type { InviteRegistration } from "@daydream/contracts";
import { Input } from "@daydream/ui";
import { Button, Field, Tab, TabList } from "@fluentui/react-components";
import {
  ArrowLeftRegular,
  ArrowRightRegular,
  KeyRegular,
  PauseRegular,
  PlayRegular,
} from "@fluentui/react-icons";
import { type ReactNode, useEffect, useLayoutEffect, useRef, useState } from "react";
import { mount } from "../../../../deploy/rauthy/gate/scene.mjs";
import "../../../../deploy/rauthy/entry.css";
import "./advanced-connection.css";

export function MoonGate({ children }: { children: ReactNode }) {
  const root = useRef<HTMLElement>(null);
  const [still, pause] = useState(false);
  useLayoutEffect(() => {
    if (root.current && typeof ResizeObserver === "function") return mount(root.current);
  }, []);
  return (
    <main ref={root} className="moon-gate gate-entry" data-still={still}>
      <section className="moon-panel" aria-label="白日梦酒店">
        <header className="gate-brand">
          <img src="./icons/icon.svg" width={48} height={48} alt="" />
          <div>
            <h1>
              <i />
              白日梦酒店
              <i />
            </h1>
            <p lang="en">Daydream Hotel</p>
          </div>
          <Button
            type="button"
            appearance="subtle"
            className="gate-motion"
            icon={still ? <PlayRegular /> : <PauseRegular />}
            aria-label={still ? "继续动效" : "暂停动效"}
            onClick={() => pause(!still)}
          />
        </header>
        {children}
      </section>
    </main>
  );
}
function EntryLayout({ register, step, tabs, fields, back, action, advanced, hint }: Slots) {
  return (
    <>
      <div className="gate-path">{tabs || <span>登录</span>}</div>
      <div className="gate-title">
        <h2>{register ? ["使用邀请", "填写账号", "设置密码"][step] : "欢迎回来"}</h2>
        {back}
      </div>
      {fields}
      {!register && (
        <div className="gate-hint" aria-live="polite">
          {hint || "确认服务器地址后，继续验证身份。"}
        </div>
      )}
      {action}
      <div className="moon-foot">
        {register && <span>第 {step + 1} 步，共 3 步</span>}
        {advanced}
      </div>
      {register && hint}
    </>
  );
}

type Slots = {
  tabs: ReactNode;
  fields: ReactNode;
  back: ReactNode;
  action: ReactNode;
  advanced: ReactNode;
  register: boolean;
  step: number;
  hint: ReactNode;
};
type EntryProps = {
  feedback?: ReactNode;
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
  feedback,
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
  const [invalid, setInvalid] = useState<{ key: string; message: string } | null>(null);
  const [step, setStep] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  const [lastScope, setLastScope] = useState(scope);
  if (lastScope !== scope) {
    setLastScope(scope);
    setStep(0);
    setInvalid(null);
  }
  const stage = register ? step : 0;
  function go(next: number) {
    setInvalid(null);
    setStep(next);
    requestAnimationFrame(() =>
      form.current?.querySelector<HTMLInputElement>("[data-fields]:not([hidden]) input")?.focus(),
    );
  }
  useEffect(() => {
    if (!register) {
      setStep(0);
      setInvalid(null);
    }
  }, [register]);
  useEffect(() => {
    const back = (event: Event) => {
      if (!stage || busy || event.defaultPrevented || form.current?.closest("[hidden]")) return;
      if (event instanceof KeyboardEvent && (event.key !== "Escape" || event.isComposing)) return;
      event.preventDefault();
      go(stage - 1);
    };
    window.addEventListener("daydream-back", back);
    window.addEventListener("keydown", back);
    return () => {
      window.removeEventListener("daydream-back", back);
      window.removeEventListener("keydown", back);
    };
  });
  const tabs = inviteAvailable && (
    <TabList
      aria-label="账号"
      className="moon-tabs"
      data-register={register}
      selectedValue={register ? "register" : "login"}
      onTabSelect={(_, data) => {
        const next = data.value === "register";
        if (next === register || busy) return;
        setStep(0);
        setInvalid(null);
        change(next);
      }}
    >
      <Tab id="signin-tab" aria-controls="gate-fields" type="button" value="login" disabled={busy}>
        已有账号
      </Tab>
      <Tab
        id="signup-tab"
        aria-controls="gate-fields"
        type="button"
        value="register"
        disabled={busy}
      >
        受邀注册
      </Tab>
    </TabList>
  );
  const fields = (
    <div
      className="gate-fields"
      id="gate-fields"
      role={inviteAvailable ? "tabpanel" : undefined}
      aria-labelledby={inviteAvailable ? (register ? "signup-tab" : "signin-tab") : undefined}
    >
      <div hidden={stage !== 0} className="moon-address">
        {address}
      </div>
      {register && <SignupFields key={scope} step={stage} busy={busy} invalid={invalid} />}
    </div>
  );
  return (
    <form
      id="connection-form"
      ref={form}
      className="moon-form"
      noValidate
      onInput={() => setInvalid(null)}
      onKeyDown={(e) => {
        if (e.nativeEvent.isComposing && e.key === "Enter") e.preventDefault();
      }}
      onSubmit={(e) => {
        e.preventDefault();
        if (busy || !canSubmit) return;
        if (register) {
          for (const field of e.currentTarget.querySelectorAll<HTMLInputElement>(
            "[data-fields]:not([hidden]) input",
          )) {
            const key = field.name;
            let message = "";
            if (!field.validity.valid)
              message =
                (
                  {
                    invite: "请输入完整的 43 位邀请码。",
                    username: "请填写 2–32 位字母、数字、下划线或短横线。",
                    email: "请输入有效的邮箱地址。",
                  } as Record<string, string>
                )[key] ?? "请填写密码。";
            if (
              key === "password" &&
              (Array.from(field.value).length < 15 || Array.from(field.value).length > 128)
            )
              message = "请使用 15–128 个字符的密码。";
            if (key === "confirm" && field.value !== new FormData(e.currentTarget).get("password"))
              message = "两次输入的密码不一致。";
            if (message) {
              setInvalid({ key, message });
              field.focus();
              return;
            }
          }
          if (stage < 2) {
            go(stage + 1);
            return;
          }
        }
        submit(e.currentTarget);
      }}
    >
      <EntryLayout
        register={register}
        step={stage}
        tabs={tabs}
        fields={fields}
        advanced={advanced}
        hint={feedback}
        back={
          stage > 0 && (
            <Button
              appearance="subtle"
              type="button"
              disabled={busy}
              icon={<ArrowLeftRegular />}
              onClick={() => go(stage - 1)}
            >
              上一步
            </Button>
          )
        }
        action={
          <Button
            type="submit"
            className="moon-action"
            disabled={busy || !canSubmit}
            icon={<ArrowRightRegular />}
            iconPosition="after"
          >
            {register ? (stage === 2 ? "注册并加入" : "下一步") : (primary ?? "登录")}
          </Button>
        }
      />
    </form>
  );
}
function SignupFields({
  step,
  busy,
  invalid,
}: { step: number; busy: boolean; invalid: { key: string; message: string } | null }) {
  return (
    <>
      <div className="moon-new" data-fields="" hidden={step !== 0}>
        <Field
          validationMessage={invalid?.key === "invite" ? invalid.message : undefined}
          label="邀请码"
          required
        >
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
      </div>
      <div className="moon-new" data-fields="" hidden={step !== 1}>
        <Field
          validationMessage={invalid?.key === "username" ? invalid.message : undefined}
          label="用户名"
          required
        >
          <Input
            name="username"
            autoComplete="username"
            disabled={busy}
            required
            pattern="[A-Za-z0-9_\-]{2,32}"
            placeholder="2–32 位字母、数字、_ 或 -"
          />
        </Field>

        <Field
          validationMessage={invalid?.key === "email" ? invalid.message : undefined}
          label="登录邮箱"
          required
        >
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
      <div
        className="moon-new"
        data-fields=""
        key={step === 2 ? "editing" : "cleared"}
        hidden={step !== 2}
      >
        <Field
          validationMessage={invalid?.key === "password" ? invalid.message : undefined}
          label="设置密码"
          required
        >
          <Input
            name="password"
            type="password"
            autoComplete="new-password"
            disabled={busy}
            required
            placeholder="15–128 个字符"
          />
        </Field>

        <Field
          validationMessage={invalid?.key === "confirm" ? invalid.message : undefined}
          label="确认密码"
          required
        >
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
