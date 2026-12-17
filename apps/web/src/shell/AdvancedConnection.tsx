import {
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  Portal,
  useModalAttributes,
} from "@fluentui/react-components";
import {
  ArrowLeftRegular,
  BuildingRegular,
  ChevronRightRegular,
  GlobeRegular,
  KeyRegular,
  OptionsRegular,
  ShieldCheckmarkRegular,
} from "@fluentui/react-icons";
import { type ReactNode, useEffect, useLayoutEffect, useRef, useState } from "react";

const parts = {
  instance: ["实例信息", BuildingRegular],
  services: ["服务地址", GlobeRegular],
  headers: ["请求头管理", OptionsRegular],
  trust: ["目录信任", ShieldCheckmarkRegular],
  credentials: ["本机凭据", KeyRegular],
} as const;
export type ConnectionPart = keyof typeof parts;

type Props = {
  signedIn: boolean;
  busy: boolean;
  warning: boolean;
  dirty: boolean;
  section: ConnectionPart | null;
  select: (id: ConnectionPart | null) => void;
  sections: Record<ConnectionPart, ReactNode>;
  feedback: ReactNode;
  save: () => void;
  cancel: () => void;
  probe: () => void;
};

export function AdvancedConnection({
  signedIn,
  busy,
  dirty,
  section,
  select,
  sections,
  save,
  cancel,
  probe,
  feedback,
  warning,
}: Props) {
  const [confirm, setConfirm] = useState(false);
  const close = useRef<HTMLButtonElement>(null);
  const previous = useRef<ConnectionPart | null>(null);
  const view = useRef<HTMLDivElement>(null);
  const narrow = "(max-width: 760px)";
  const [mobile, setMobile] = useState(() => window.matchMedia?.(narrow).matches ?? false);
  const current = section ?? (mobile ? null : "instance");
  const { modalAttributes } = useModalAttributes();
  useEffect(() => {
    const media = window.matchMedia?.(narrow);
    if (!media) return;
    const update = () => setMobile(media.matches);
    media.addEventListener?.("change", update);
    return () => media.removeEventListener?.("change", update);
  }, []);
  useLayoutEffect(() => {
    if (view.current) view.current.scrollTop = 0;
    if (!current && previous.current) document.getElementById(`go-${previous.current}`)?.focus();
    else if (mobile || !previous.current) close.current?.focus();
    previous.current = current;
  }, [current, mobile]);
  function leave() {
    if (!busy) {
      if (dirty) setConfirm(true);
      else cancel();
    }
  }
  function back() {
    if (mobile && section) select(null);
    else leave();
  }
  useEffect(() => {
    const onBack = (e: Event) => {
      if (e instanceof KeyboardEvent && e.key !== "Escape") return;
      if (warning || confirm) {
        if (e.type === "daydream-back") {
          e.preventDefault();
          if (confirm) setConfirm(false);
          else
            document.activeElement?.dispatchEvent(
              new KeyboardEvent("keydown", { key: "Escape", bubbles: true }),
            );
        }
        return;
      }
      e.preventDefault();
      back();
    };
    window.addEventListener("keydown", onBack);
    window.addEventListener("daydream-back", onBack);
    return () => {
      window.removeEventListener("keydown", onBack);
      window.removeEventListener("daydream-back", onBack);
    };
  });
  return (
    <Portal>
      <div className="lake-settings" {...modalAttributes}>
        <section id="connection-advanced" aria-labelledby="advanced-title" className="lake-sheet">
          <header>
            <Button
              type="button"
              appearance="subtle"
              ref={close}
              disabled={busy}
              onClick={back}
              icon={<ArrowLeftRegular />}
              aria-label={mobile && section ? "返回分类" : signedIn ? "返回设置" : "返回登录"}
            />
            <h2 id="advanced-title">{mobile && section ? parts[section][0] : "高级连接设置"}</h2>
          </header>
          <div className="lake-layout">
            {(!mobile || !current) && (
              <nav aria-label="连接设置分区">
                {(Object.keys(parts) as ConnectionPart[]).map((id) => {
                  const [label, Icon] = parts[id];
                  return sections[id] ? (
                    <Button
                      type="button"
                      appearance="subtle"
                      id={`go-${id}`}
                      key={id}
                      icon={<Icon />}
                      aria-current={current === id ? "page" : undefined}
                      onClick={() => select(id)}
                    >
                      {label}
                      {mobile && <ChevronRightRegular />}
                    </Button>
                  ) : null;
                })}
              </nav>
            )}
            {current && (
              <div ref={view} className="lake-edit">
                {!mobile && <h3>{parts[current][0]}</h3>}
                <div key={current} className="space-y-4">
                  {sections[current]}
                </div>
              </div>
            )}
          </div>
          {feedback}
          <footer>
            <Button type="button" appearance="outline" disabled={busy} onClick={probe}>
              测试连接
            </Button>
            <Button type="button" appearance="subtle" disabled={busy} onClick={leave}>
              取消
            </Button>
            <Button appearance="primary" type="button" disabled={busy} onClick={save}>
              保存并返回
            </Button>
          </footer>
        </section>
        <Dialog modalType="alert" open={confirm} onOpenChange={(_, d) => setConfirm(d.open)}>
          <DialogSurface>
            <DialogBody>
              <DialogTitle>放弃未保存的更改？</DialogTitle>
              <DialogContent>只撤销本次高级设置中的修改。</DialogContent>
              <DialogActions>
                <Button type="button" appearance="outline" onClick={() => setConfirm(false)}>
                  继续编辑
                </Button>
                <Button type="button" onClick={cancel}>
                  放弃更改
                </Button>
              </DialogActions>
            </DialogBody>
          </DialogSurface>
        </Dialog>
      </div>
    </Portal>
  );
}
