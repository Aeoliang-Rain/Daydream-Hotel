import {
  Button,
  SearchBox,
  Switch,
  Tab,
  TabList,
  makeStyles,
  tokens,
} from "@fluentui/react-components";
import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import {
  type Account,
  type Listing,
  type LoginMethod,
  type LoginPolicy as Policy,
  catalogPageSize,
  client,
} from "../../../platform/sdk/src/client";
import type { Settings } from "../../../platform/sdk/src/policy";
import { BuildPolicy } from "./BuildPolicy";
import { ConnectorSettings, FunctionSettings } from "./CloudPanel";
import { DeviceRecovery } from "./Devices";
import { EditionPolicy } from "./EditionPolicy";
import { ForgePanel } from "./ForgePanel";
import { LegalEditor } from "./LegalEditor";
import { LegalRights } from "./LegalRights";
import { Reports } from "./ListingPanel";
import { OfflinePolicy } from "./Offline";
import { PolicyPanel } from "./PolicyPanel";
import { ProtocolPanel } from "./ProtocolPanel";
import { History } from "./RecoveryPanel";
import { StoragePanel } from "./StoragePanel";
import { TransferPanel } from "./TransferPanel";
import { rpc } from "./connection";

const useStyles = makeStyles({
  root: {
    display: "flex",
    flexDirection: "column",
    gap: "18px",
    minWidth: 0,
    "& .fui-Input": {
      minHeight: "36px",
      maxWidth: "360px",
    },
    "& .fui-Input__input": {
      minHeight: "32px",
    },
    "& .fui-Select": {
      maxWidth: "360px",
    },
    "& .fui-Select__select": {
      minHeight: "36px",
    },
    "& [data-legal-grid] .fui-Input": {
      maxWidth: "100%",
    },
    "& .transfer .fui-Input": {
      maxWidth: "100%",
    },
    "& .fui-Button": {
      minHeight: "36px",
      minWidth: "32px",
    },
    "& .fui-Tab": {
      minHeight: "36px",
    },
    "& .fui-Checkbox": {
      minHeight: "36px",
      alignItems: "center",
    },
    "& .fui-Switch": {
      minHeight: "36px",
      alignItems: "center",
    },
    "& summary": {
      minHeight: "36px",
      display: "flex",
      width: "100%",
      alignItems: "center",
      gap: "8px",
      cursor: "pointer",
      listStyleType: "none",
      "&::-webkit-details-marker": {
        display: "none",
      },
    },
    "& summary:not([data-has-chevron])::before": {
      content: '""',
      width: "6px",
      height: "6px",
      flexShrink: 0,
      marginRight: "2px",
      borderRightWidth: "1.75px",
      borderRightStyle: "solid",
      borderRightColor: "currentColor",
      borderBottomWidth: "1.75px",
      borderBottomStyle: "solid",
      borderBottomColor: "currentColor",
      transform: "rotate(-45deg)",
      transitionProperty: "transform",
      transitionDuration: "140ms",
      transitionTimingFunction: "ease",
    },
    "& details[open] > summary:not([data-has-chevron])::before": {
      transform: "rotate(45deg)",
    },
    "& label:has(> input[type='checkbox'])": {
      display: "inline-flex",
      alignItems: "center",
      gap: "6px",
      minHeight: "36px",
      paddingTop: "2px",
      paddingBottom: "2px",
      paddingLeft: "4px",
      paddingRight: "8px",
      borderRadius: tokens.borderRadiusMedium,
      cursor: "pointer",
    },
    "& input[type='checkbox']:not(.fui-Checkbox__input):not(.fui-Switch__input)": {
      appearance: "none",
      position: "relative",
      width: "32px",
      height: "32px",
      minWidth: "32px",
      minHeight: "32px",
      margin: 0,
      flexShrink: 0,
      cursor: "pointer",
      backgroundColor: "transparent",
      border: "none",
      display: "inline-grid",
      placeItems: "center",
    },
    "& input[type='checkbox']:not(.fui-Checkbox__input):not(.fui-Switch__input)::before": {
      content: '""',
      width: "18px",
      height: "18px",
      borderRadius: tokens.borderRadiusSmall,
      border: `1.5px solid ${tokens.colorNeutralStrokeAccessible}`,
      backgroundColor: tokens.colorNeutralBackground1,
      boxSizing: "border-box",
    },
    "& input[type='checkbox']:not(.fui-Checkbox__input):not(.fui-Switch__input):checked::before": {
      border: `1.5px solid ${tokens.colorCompoundBrandBackground}`,
      backgroundColor: tokens.colorCompoundBrandBackground,
    },
    "& input[type='checkbox']:not(.fui-Checkbox__input):not(.fui-Switch__input):focus-visible::before":
      {
        outlineWidth: "2px",
        outlineStyle: "solid",
        outlineColor: tokens.colorStrokeFocus2,
        outlineOffset: "2px",
      },
    "& input[type='checkbox']:not(.fui-Checkbox__input):not(.fui-Switch__input):checked::after": {
      content: '""',
      position: "absolute",
      width: "5px",
      height: "9px",
      borderRightWidth: "2px",
      borderRightStyle: "solid",
      borderRightColor: tokens.colorNeutralForegroundOnBrand,
      borderBottomWidth: "2px",
      borderBottomStyle: "solid",
      borderBottomColor: tokens.colorNeutralForegroundOnBrand,
      transform: "translateY(-1px) rotate(45deg)",
    },
  },
  card: {
    display: "flex",
    flexDirection: "column",
    gap: "14px",
    padding: "16px",
    borderRadius: tokens.borderRadiusXLarge,
    backgroundColor: tokens.colorNeutralBackground1,
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    minWidth: 0,
  },
  embeddedPanel: {
    "& > .panel": {
      border: "none",
      padding: 0,
      borderRadius: tokens.borderRadiusNone,
    },
  },
});

type Run = (fn: () => Promise<unknown>) => void;
const api = client(rpc);

type AllowSwitch = (event: React.ChangeEvent<HTMLInputElement>) => boolean;

// A browser can retarget a tap in a gap to a nearby input or its label.
// Only hit-test actual switch clicks. Keyboard and assistive activation
// need no pointer, and a rejected input event cannot affect a later click.
function useSwitchTarget() {
  const press = useRef<PointerEvent | null>(null);
  const rejected = useRef<Event | null>(null);
  function reset() {
    press.current = null;
    rejected.current = null;
  }
  const capture = {
    onPointerDownCapture(event: React.PointerEvent) {
      press.current = event.nativeEvent;
    },
    onPointerCancelCapture: reset,
    onKeyDownCapture: reset,
    onClickCapture(event: React.MouseEvent) {
      const point = press.current;
      reset();
      const target = event.target;
      if (!point || !event.detail || !(target instanceof Element)) return;
      const input = target.closest(".adminSwitch")?.querySelector("input");
      if (!input || input.disabled) return;
      const hit = input.ownerDocument.elementFromPoint?.(point.clientX, point.clientY);
      if (
        !hit ||
        hit === input ||
        Array.from(input.labels ?? []).some((label) => label.contains(hit))
      )
        return;
      if (target === input) rejected.current = event.nativeEvent;
      // A label would forward a second, coordinate-free click to its input.
      else if (target.closest("label")) event.preventDefault();
    },
  };
  const allow: AllowSwitch = (event) => event.nativeEvent !== rejected.current;
  return { capture, allow };
}

function LoginPolicy({ run, allow }: { run: Run; allow: AllowSwitch }) {
  const [current, update] = useState<Policy>();
  const [selected, setSelected] = useState<LoginMethod[]>([]);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  const receive = useCallback((v: Policy) => {
    update(v);
    setSelected(v.modes);
  }, []);
  const load = useCallback(async () => {
    receive(await api.loginPolicy());
    setSaved(false);
  }, [receive]);
  useEffect(() => run(load), [run, load]);
  return (
    <section className="panel stack" aria-labelledby="policy-title">
      <h2 id="policy-title">酒店认证方式</h2>
      <p>每款软件只会提供已部署且在此允许的方式。保存会使尚未完成的登录请求失效。</p>
      {current &&
        (["external", "internal"] as const).map((m) => (
          <Switch
            className="adminSwitch"
            key={m}
            disabled={saving}
            checked={selected.includes(m)}
            label={m === "internal" ? "内置认证" : "外部认证"}
            onChange={(event, data) => {
              if (!allow(event)) return;
              setSaved(false);
              setSelected((v) => (data.checked ? [...v, m] : v.filter((k) => k !== m)));
            }}
          />
        ))}
      {current && !selected.length && <p role="alert">请至少保留一种认证方式。</p>}
      <div className="row">
        <Button
          disabled={
            !current ||
            !selected.length ||
            saving ||
            (selected.length === current.modes.length &&
              selected.every((m) => current.modes.includes(m)))
          }
          onClick={() =>
            run(async () => {
              setSaving(true);
              try {
                receive(
                  await api.setLoginPolicy({
                    revision: current?.revision ?? -1,
                    modes: selected,
                  }),
                );
                setSaved(true);
              } finally {
                setSaving(false);
              }
            })
          }
        >
          保存认证设置
        </Button>
        <Button disabled={saving} onClick={() => run(load)}>
          重新读取
        </Button>
      </div>
      {saved && <output>认证设置已保存。</output>}
    </section>
  );
}

type AdminSection = "catalog" | "policy" | "sdk" | "storage" | "recovery";
const sections: ReadonlyArray<{ id: AdminSection; label: string }> = [
  { id: "catalog", label: "梦境与版本" },
  { id: "policy", label: "认证与条款" },
  { id: "sdk", label: "能力与构建" },
  { id: "storage", label: "存储与记录" },
  { id: "recovery", label: "备份与迁移" },
];

export function AdminView({ run, account }: { run: Run; account: Account }) {
  const { capture, allow } = useSwitchTarget();
  const styles = useStyles();
  const [section, setSection] = useState<AdminSection>("catalog");
  const [apps, list] = useState<Listing[]>([]);
  const [usage, report] = useState<{ traveler: string; dream: string; bytes: number }[]>([]);
  const [storageLoaded, setStorageLoaded] = useState(false);
  const [sharedPolicy, setSharedPolicy] = useState<Settings>();
  const tabsId = useId();
  const tabs = useRef<HTMLDivElement>(null);
  const [catalogLoaded, setCatalogLoaded] = useState(false);
  const [catalogText, setCatalogText] = useState("");
  const [catalogPage, setCatalogPage] = useState<{ q: string; offset: number; next?: number }>({
    q: "",
    offset: 0,
  });
  const catalogScope = useRef(catalogPage);
  const catalogRead = useRef(0);
  const [catalogBusy, readingCatalog] = useState(false);

  useLayoutEffect(() => {
    const bar = tabs.current;
    const selected = bar?.ownerDocument.getElementById(`${tabsId}-tab-${section}`);
    if (!bar || !selected) return;
    // Keep the active tab visible without moving the page's vertical position.
    const reveal = () => {
      const bounds = bar.getBoundingClientRect();
      const tab = selected.getBoundingClientRect();
      if (tab.left < bounds.left) bar.scrollLeft += tab.left - bounds.left;
      else if (tab.right > bounds.right) bar.scrollLeft += tab.right - bounds.right;
    };
    reveal();
    const observer = typeof ResizeObserver === "function" ? new ResizeObserver(reveal) : undefined;
    observer?.observe(bar);
    observer?.observe(selected);
    window.addEventListener("resize", reveal);
    return () => {
      observer?.disconnect();
      window.removeEventListener("resize", reveal);
    };
  }, [section, tabsId]);

  const loadCatalog = useCallback(async (q: string, offset: number) => {
    const request = ++catalogRead.current;
    readingCatalog(true);
    try {
      const page = await api.catalogPage({ q, offset });
      if (request !== catalogRead.current) return;
      catalogScope.current = { q, offset, next: page.next };
      setCatalogPage(catalogScope.current);
      list(page.items);
      setCatalogLoaded(true);
    } finally {
      if (request === catalogRead.current) readingCatalog(false);
    }
  }, []);
  const refreshCatalog = useCallback(() => {
    const { q, offset } = catalogScope.current;
    return loadCatalog(q, offset);
  }, [loadCatalog]);
  const refreshStorage = useCallback(async () => {
    report(await rpc<{ traveler: string; dream: string; bytes: number }[]>("storage"));
    setStorageLoaded(true);
  }, []);

  useEffect(() => {
    if (section === "catalog") {
      run(refreshCatalog);
    } else if (section === "storage" && !storageLoaded) {
      run(refreshStorage);
    }
  }, [section, storageLoaded, run, refreshCatalog, refreshStorage]);

  return (
    <div className={styles.root} data-admin-root="true" {...capture}>
      <TabList
        ref={tabs}
        aria-label="酒店管理分组"
        selectedValue={section}
        onTabSelect={(_, d) => setSection(String(d.value) as AdminSection)}
      >
        {sections.map((item) => (
          <Tab
            key={item.id}
            id={`${tabsId}-tab-${item.id}`}
            aria-controls={`${tabsId}-panel-${item.id}`}
            value={item.id}
          >
            {item.label}
          </Tab>
        ))}
      </TabList>
      <div
        role="tabpanel"
        id={`${tabsId}-panel-${section}`}
        aria-labelledby={`${tabsId}-tab-${section}`}
        className="stack"
      >
        {section === "catalog" && (
          <>
            <section
              className={styles.card}
              data-overview-card="featured"
              aria-labelledby="featured-dreams-title"
            >
              <h2 id="featured-dreams-title">精选梦境</h2>
              <form
                aria-label="筛选已上架梦境"
                className="row"
                onSubmit={(event) => {
                  event.preventDefault();
                  run(() => loadCatalog(catalogText.trim(), 0));
                }}
              >
                <SearchBox
                  aria-label="搜索已上架梦境"
                  placeholder="名称、标识或类型"
                  maxLength={256}
                  value={catalogText}
                  onChange={(_, data) => setCatalogText(data.value)}
                />
                <Button type="submit" disabled={catalogBusy}>
                  搜索
                </Button>
                {catalogPage.q && (
                  <Button
                    type="button"
                    disabled={catalogBusy}
                    onClick={() => {
                      setCatalogText("");
                      run(() => loadCatalog("", 0));
                    }}
                  >
                    显示全部
                  </Button>
                )}
              </form>
              {catalogLoaded && !apps.length && (catalogPage.q || catalogPage.offset > 0) && (
                <output>此页没有匹配的梦境。</output>
              )}
              {catalogLoaded && !apps.length && !catalogPage.q && !catalogPage.offset && (
                <>
                  <p>
                    暂无已上架的梦境。先核对登录与构建设置，再请造梦者在造梦空间提交首个梦境、发布条款并上架。
                  </p>
                  <div className="row">
                    <Button onClick={() => setSection("policy")}>核对认证与条款</Button>
                    <Button onClick={() => setSection("sdk")}>查看构建方式与能力</Button>
                  </div>
                </>
              )}
              {apps.length > 0 && (
                <p>
                  本页已上架 {apps.length} 个梦境，其中{" "}
                  {apps.filter((app) => app.recommended).length} 个已精选。打开开关即可在大厅推荐。
                </p>
              )}
              {apps.map((x) => (
                <Switch
                  className="adminSwitch"
                  key={x.id}
                  checked={x.recommended}
                  disabled={catalogBusy}
                  label={x.title}
                  onChange={(event, v) => {
                    if (!allow(event)) return;
                    run(async () => {
                      await rpc("recommend", { dream: x.id, enabled: v.checked });
                      await refreshCatalog();
                    });
                  }}
                />
              ))}
              {(catalogPage.offset > 0 || catalogPage.next !== undefined) && (
                <div className="row">
                  <Button
                    disabled={catalogBusy || !catalogPage.offset}
                    onClick={() =>
                      run(() =>
                        loadCatalog(
                          catalogPage.q,
                          Math.max(0, catalogPage.offset - catalogPageSize),
                        ),
                      )
                    }
                  >
                    上一页
                  </Button>
                  <output>第 {Math.floor(catalogPage.offset / catalogPageSize) + 1} 页</output>
                  <Button
                    disabled={catalogBusy || catalogPage.next === undefined}
                    onClick={() => run(() => loadCatalog(catalogPage.q, catalogPage.next!))}
                  >
                    下一页
                  </Button>
                </div>
              )}
            </section>
            <section
              className={styles.card}
              data-overview-card="reports"
              aria-labelledby="admin-reports-title"
            >
              <h2 id="admin-reports-title">大厅举报与申诉</h2>
              <p>查看并处理旅者提交的梦境举报、评价举报与造梦者申诉。</p>
              <div className={styles.embeddedPanel}>
                <Reports admin run={run} />
              </div>
            </section>
            <div className={styles.card} data-overview-card="protocol">
              <ProtocolPanel run={run} refresh={refreshCatalog} />
            </div>
            <div className={styles.card} data-overview-card="edition">
              <EditionPolicy apps={apps} run={run} refresh={refreshCatalog} />
            </div>
          </>
        )}
        {section === "policy" && (
          <>
            <LoginPolicy run={run} allow={allow} />
            <OfflinePolicy run={run} />
            <LegalEditor />
            <LegalRights admin />
            <div className={styles.card}>
              <DeviceRecovery key={account.id} account={account} />
            </div>
          </>
        )}
        {section === "sdk" && (
          <>
            <PolicyPanel
              product="admin"
              run={run}
              initial={sharedPolicy}
              onLoaded={setSharedPolicy}
            />
            <FunctionSettings run={run} allow={allow} />
            <div className={styles.card}>
              <ConnectorSettings payer="instance" />
            </div>
            <ForgePanel run={run} />
            <BuildPolicy run={run} />
          </>
        )}
        {section === "storage" && (
          <>
            <StoragePanel policy={sharedPolicy} onPolicy={setSharedPolicy} />
            <section className={styles.card} aria-labelledby="admin-record-history">
              <div className="row">
                <h3 id="admin-record-history">记录历史</h3>
                <Button onClick={() => run(refreshStorage)}>刷新记录历史</Button>
              </div>
              <p>梦境记录逻辑字节数，含历史版本，未扣除重复数据。</p>
              {usage.map((u) => (
                <div key={u.traveler + u.dream} className="panel">
                  旅者 {u.traveler}
                  <br />
                  梦境 {u.dream}
                  <br />
                  {Number(u.bytes).toLocaleString("zh-CN")} B
                </div>
              ))}
            </section>
          </>
        )}
        {section === "recovery" && (
          <>
            <History run={run} />
            <TransferPanel />
          </>
        )}
      </div>
    </div>
  );
}
