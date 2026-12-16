import { Button } from "@fluentui/react-components";
import { PauseRegular, PlayRegular } from "@fluentui/react-icons";
import { type ReactNode, useLayoutEffect, useRef, useState } from "react";
import { mount } from "../../../../deploy/rauthy/gate/mobile.mjs";
import type { Slots } from "./MoonGate.js";

export function MobileGate({ children }: { children: ReactNode }) {
  const root = useRef<HTMLElement>(null);
  const [still, pause] = useState(false);
  useLayoutEffect(() => {
    if (!root.current || typeof ResizeObserver !== "function") return;
    return mount(root.current);
  }, []);
  return (
    <main ref={root} className="moon-gate gate-mobile" data-still={still}>
      <section className="moon-panel" aria-label="白日梦酒店">
        <Button
          type="button"
          appearance="subtle"
          className="gate-motion"
          icon={still ? <PlayRegular /> : <PauseRegular />}
          aria-label={still ? "继续动效" : "暂停动效"}
          onClick={() => pause(!still)}
        />
        <header className="gate-brand">
          <h1>
            <i />
            白日梦酒店
            <i />
          </h1>
          <p>Daydream Hotel</p>
        </header>
        {children}
      </section>
    </main>
  );
}
export function MobileForm({ register, step, tabs, fields, back, action, advanced, hint }: Slots) {
  return (
    <>
      <div className="phone-back">{back}</div>
      <div className="phone-switch">{tabs}</div>
      {fields}
      {!register && (
        <div className="gate-hint" aria-live="polite">
          {hint || "确认服务器地址后，继续验证身份。"}
        </div>
      )}
      {action}
      <div className="moon-foot">
        {register && <span>{step + 1} / 3</span>}
        {advanced}
      </div>
      {register && hint}
    </>
  );
}
