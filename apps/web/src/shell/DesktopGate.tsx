import { Button } from "@fluentui/react-components";
import { PauseRegular, PlayRegular } from "@fluentui/react-icons";
import { type ReactNode, useLayoutEffect, useRef, useState } from "react";
import { mount } from "../../../../deploy/rauthy/gate/desktop.mjs";
import type { Slots } from "./MoonGate.js";

export function DesktopGate({ children }: { children: ReactNode }) {
  const root = useRef<HTMLElement>(null);
  const [still, pause] = useState(false);
  useLayoutEffect(() => {
    if (root.current && typeof ResizeObserver === "function") return mount(root.current);
  }, []);
  return (
    <main ref={root} className="moon-gate gate-desktop" data-still={still}>
      <section className="moon-panel" aria-label="白日梦酒店">
        <header className="gate-brand">
          <img src="./icons/icon.svg" alt="" />
          <div>
            <h1>Daydream Hotel</h1>
            <p>白日梦酒店</p>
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
export function DesktopForm({ register, step, tabs, fields, back, action, advanced, hint }: Slots) {
  return (
    <>
      <div className="desk-path">{tabs || <span>登录</span>}</div>
      <div className="desk-caption">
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
