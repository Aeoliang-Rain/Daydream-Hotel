import { Button, Spinner } from "@fluentui/react-components";
import {
  ArrowLeftRegular,
  CheckmarkRegular,
  ChevronRightRegular,
  CopyRegular,
} from "@fluentui/react-icons";
import {
  type ReactNode,
  Suspense,
  lazy,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import type { Account } from "../../../platform/sdk/src/client";
import { manifestVersion, protocolVersion, sdkVersion } from "../../../platform/sdk/src/index";
import { Accounts } from "./Accounts";
import { useHotelBack } from "./HotelBack";
import { acknowledged, copyText } from "./LegalNotice";
import { VisitPanel } from "./VisitPanel";
import fontNotices from "./art/fonts/NOTICE.txt?raw";
import { native, post, windowsClient } from "./connection";
import {
  type Prepared,
  key,
  notice,
  preferences,
  read,
  saved,
  title,
  version,
} from "./hotelStartup";

const isTraveler =
  import.meta.env.VITE_PRODUCT !== "admin" && import.meta.env.VITE_PRODUCT !== "studio";
const isAdmin = import.meta.env.VITE_PRODUCT === "admin";
const isStudio = import.meta.env.VITE_PRODUCT === "studio";

const ConnectorSettings = isTraveler
  ? lazy(() => import("./CloudPanel").then((m) => ({ default: m.ConnectorSettings })))
  : null;
const PolicyPanel = isTraveler
  ? lazy(() => import("./PolicyPanel").then((m) => ({ default: m.PolicyPanel })))
  : null;
const Prompt = lazy(() => import("./Prompt").then((m) => ({ default: m.Prompt })));
const Devices = isTraveler
  ? lazy(() => import("./Devices").then((m) => ({ default: m.Devices })))
  : null;
const AutomationPanel = isTraveler
  ? lazy(() => import("./AutomationPanel").then((m) => ({ default: m.AutomationPanel })))
  : null;
const PushSettings = !isStudio
  ? lazy(() => import("./PushSettings").then((m) => ({ default: m.PushSettings })))
  : null;
const Reports = !isAdmin
  ? lazy(() => import("./ListingPanel").then((m) => ({ default: m.Reports })))
  : null;
const PrivacyPanel = isTraveler
  ? lazy(() => import("./PrivacyPanel").then((m) => ({ default: m.PrivacyPanel })))
  : null;
const LegalRights = lazy(() => import("./LegalRights").then((m) => ({ default: m.LegalRights })));
const AgreementPanel = lazy(() =>
  import("./LegalView").then((m) => ({ default: m.AgreementPanel })),
);

type Run = (fn: () => Promise<unknown>) => void;

function NoticeDetails({ prepared }: { prepared: Prepared }) {
  const [stored, remember] = useState(() => acknowledged(prepared, read(key)));
  const [result, report] = useState("");
  const [pending, wait] = useState(false);
  async function resetNotice() {
    wait(true);
    try {
      if (native) {
        await saved;
        const reply = await post("preferences", { name: key, action: "forgetNotice" });
        if (!reply.removed) throw Error("PREFERENCES_UNAVAILABLE");
        delete preferences[key];
      } else {
        localStorage.removeItem(key);
      }
      remember(false);
      report("已清除这款应用的本机知悉记录。下次启动将重新提示，当前登录和协议选择保持不变。");
    } catch {
      report("无法清除本机知悉记录，请重试。");
    } finally {
      wait(false);
    }
  }
  return (
    <section className="stack">
      <h3>首次使用声明</h3>
      <article className="legal">{notice}</article>
      <details>
        <summary>字体与许可</summary>
        <p>界面使用 Noto Sans SC，品牌和标题使用 Noto Serif SC，代码使用 JetBrains Mono。</p>
        <textarea
          aria-label="字体许可全文"
          className="fontNotices"
          lang="en"
          readOnly
          value={fontNotices}
        />
      </details>
      {stored && (
        <Button disabled={pending} onClick={resetNotice}>
          下次启动重新提示
        </Button>
      )}
      {result && <output>{result}</output>}
    </section>
  );
}

export function SettingsView({
  prepared,
  run,
  account,
  logout,
  appearance,
  phone = false,
}: {
  phone?: boolean;
  prepared: Prepared;
  run: Run;
  account: Account;
  logout: () => void;
  appearance: ReactNode;
}) {
  const cats = ["账号与连接", "外观与动态效果", "AI 提示词", "声明与隐私"];
  if (account.product === "traveler") cats.push("设备与加密");
  if (account.product !== "admin") cats.push("举报与申诉");
  const automation = account.product === "traveler" && windowsClient && !!account.context;
  if (account.product === "traveler") cats.push("自动化授权");
  if (account.product !== "studio")
    cats.push(account.product === "admin" ? "推送通道" : "通知与提醒");
  const [selected, select] = useState(0);
  const [inSection, enterSection] = useState(!phone);
  const position = useRef(0);
  const content = useRef<HTMLDivElement>(null);
  const jump = useRef<"category" | "list" | undefined>(undefined);
  const directory = phone && !inSection;
  function showList() {
    jump.current = "list";
    enterSection(false);
  }
  useHotelBack("shelf", phone && inSection ? showList : undefined);
  useLayoutEffect(() => {
    if (!phone) enterSection(true);
  }, [phone]);
  const [copiedId, setCopiedId] = useState(false);
  useEffect(() => {
    if (!copiedId) return;
    const timer = window.setTimeout(() => setCopiedId(false), 2400);
    return () => window.clearTimeout(timer);
  }, [copiedId]);
  const catCount = cats.length;
  const activeIndex = selected >= 0 && selected < catCount ? selected : 0;
  useEffect(() => {
    if (selected < 0 || selected >= catCount) select(0);
  }, [selected, catCount]);
  const current = cats[activeIndex] ?? cats[0] ?? "";
  const categories = useRef<HTMLElement>(null);
  useLayoutEffect(() => {
    const nav = categories.current;
    if (!nav || !current) return;
    const pane = nav.closest("main");
    if (jump.current === "list" && directory) {
      if (pane) pane.scrollTop = position.current;
      nav.querySelector<HTMLElement>('[aria-current="true"]')?.focus({ preventScroll: true });
    } else if (jump.current === "category" && !directory) {
      if (pane) pane.scrollTop = 0;
      if (phone)
        content.current
          ?.querySelector<HTMLElement>(".settingsBack")
          ?.focus({ preventScroll: true });
    }
    jump.current = undefined;
    if (phone) return;
    // Keep the active category visible without moving the editor or stealing focus.
    function reveal() {
      if (!nav) return;
      const selected = nav.querySelector<HTMLElement>('[aria-current="true"]');
      if (!selected) return;
      const outer = nav.getBoundingClientRect();
      const item = selected.getBoundingClientRect();
      if (item.left < outer.left) nav.scrollLeft += item.left - outer.left;
      else if (item.right > outer.right) nav.scrollLeft += item.right - outer.right;
      if (item.top < outer.top) nav.scrollTop += item.top - outer.top;
      else if (item.bottom > outer.bottom) nav.scrollTop += item.bottom - outer.bottom;
    }
    reveal();
    if (typeof ResizeObserver === "undefined") {
      window.addEventListener("resize", reveal);
      return () => window.removeEventListener("resize", reveal);
    }
    const observer = new ResizeObserver(reveal);
    observer.observe(nav);
    return () => observer.disconnect();
  }, [current, directory, phone]);
  return (
    <div className="preferences" data-phone={phone} data-directory={directory}>
      <nav ref={categories} aria-label="设置" hidden={phone && !directory}>
        <h2>设置</h2>
        {cats.map((v, i) => (
          <button
            key={v}
            type="button"
            data-start={i === 0 || v === "声明与隐私" || v === "举报与申诉"}
            aria-current={activeIndex === i}
            onClick={() => {
              if (directory) position.current = categories.current?.closest("main")?.scrollTop ?? 0;
              if (directory || activeIndex !== i) jump.current = "category";
              select(i);
              enterSection(true);
            }}
          >
            {v}
            {phone && <ChevronRightRegular aria-hidden="true" />}
          </button>
        ))}
      </nav>
      {!directory && (
        <div className="settingsDetails" ref={content}>
          {phone && (
            <Button
              className="settingsBack"
              appearance="subtle"
              icon={<ArrowLeftRegular />}
              onClick={showList}
            >
              返回设置
            </Button>
          )}
          <Suspense fallback={<Spinner label="正在加载设置" />}>
            {activeIndex === 0 ? (
              <section className="stack">
                <h2>{account.name}</h2>
                <Accounts me={account} />
                <VisitPanel key={`visit-${account.id}`} account={account} />
                {account.product === "traveler" && ConnectorSettings && (
                  <ConnectorSettings key={`connector-${account.id}`} payer="traveler" />
                )}
                {account.product === "traveler" && PolicyPanel && (
                  <PolicyPanel product="traveler" run={run} />
                )}
                <dl className="settingsMeta" aria-label="软件与酒店信息">
                  <dt>当前软件</dt>
                  <dd>
                    {title} {version}
                  </dd>
                  <dt>梦境 SDK</dt>
                  <dd>
                    {sdkVersion} · 通信协议 {protocolVersion} · 清单格式 {manifestVersion}
                  </dd>
                  <dt>酒店标识</dt>
                  <dd>
                    <code dir="ltr">{account.instance}</code>
                    <Button
                      appearance="outline"
                      icon={copiedId ? <CheckmarkRegular /> : <CopyRegular />}
                      onClick={async (event) => {
                        try {
                          if (typeof navigator.clipboard?.writeText === "function") {
                            await navigator.clipboard.writeText(account.instance);
                          } else {
                            await copyText(account.instance, event);
                          }
                          setCopiedId(true);
                        } catch {
                          /* fallback manual selection via user-select: text */
                        }
                      }}
                    >
                      {copiedId ? "已复制" : "复制标识"}
                    </Button>
                  </dd>
                  <dt>酒店服务</dt>
                  <dd>
                    {account.version} · {account.channel}
                  </dd>
                </dl>
                <div>
                  <Button onClick={logout}>退出登录</Button>
                </div>
              </section>
            ) : activeIndex === 1 ? (
              <section className="stack">
                <h2>外观与动态效果</h2>
                {appearance}
              </section>
            ) : activeIndex === 2 ? (
              <Prompt
                automation={automation}
                studioBuild={windowsClient && account.product === "studio" && !!account.context}
                key={JSON.stringify([account.instance, account.id, account.context])}
                product={account.product}
                version={version}
              />
            ) : current === "设备与加密" && account.product === "traveler" && Devices ? (
              <Devices key={account.id} account={account} />
            ) : current === "自动化授权" && automation && AutomationPanel ? (
              <AutomationPanel
                key={JSON.stringify([account.instance, account.id, account.context])}
                account={account}
              />
            ) : current === "自动化授权" ? (
              <section className="stack">
                <h2>自动化授权</h2>
                <p>
                  本机工具配对仅在已登录的 Windows
                  旅者客户端开放。工具授权需要本人在独立窗口中确认。
                </p>
              </section>
            ) : ["通知与提醒", "推送通道"].includes(current) && PushSettings ? (
              <PushSettings key={account.id} account={account} />
            ) : current === "举报与申诉" && Reports ? (
              account.disconnected ? (
                <p>请连接酒店后再查看处理结果。</p>
              ) : (
                <Reports run={run} />
              )
            ) : (
              <div className="stack">
                {account.product === "traveler" && PrivacyPanel && (
                  <PrivacyPanel key={`privacy-${account.id}`} />
                )}
                {!account.disconnected && <LegalRights key={`rights-${account.id}`} />}
                {!account.disconnected && (
                  <AgreementPanel key={`agreement-${account.id}`} onWithdraw={logout} />
                )}
                <NoticeDetails prepared={prepared} />
              </div>
            )}
          </Suspense>
        </div>
      )}
    </div>
  );
}
