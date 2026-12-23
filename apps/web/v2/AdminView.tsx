import { Button, Switch, Tab, TabList } from "@fluentui/react-components";
import { useCallback, useEffect, useId, useState } from "react";
import {
  type Account,
  type Listing,
  type LoginMethod,
  type LoginPolicy as Policy,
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

type Run = (fn: () => Promise<unknown>) => void;
const api = client(rpc);

function LoginPolicy({ run }: { run: Run }) {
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
            key={m}
            disabled={saving}
            checked={selected.includes(m)}
            label={m === "internal" ? "内置认证" : "外部认证"}
            onChange={(_, data) => {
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
  const [section, setSection] = useState<AdminSection>("catalog");
  const [apps, list] = useState<Listing[]>([]);
  const [usage, report] = useState<{ traveler: string; dream: string; bytes: number }[]>([]);
  const [storageLoaded, setStorageLoaded] = useState(false);
  const [sharedPolicy, setSharedPolicy] = useState<Settings>();
  const tabsId = useId();

  const refreshCatalog = useCallback(async () => {
    list(await api.catalog());
  }, []);
  const refreshStorage = useCallback(async () => {
    const [catalogApps, storageRows] = await Promise.all([
      api.catalog(),
      rpc<{ traveler: string; dream: string; bytes: number }[]>("storage"),
    ]);
    list(catalogApps);
    report(storageRows);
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
    <div className="stack">
      <TabList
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
            <ProtocolPanel run={run} refresh={refreshCatalog} />
            <EditionPolicy apps={apps} run={run} refresh={refreshCatalog} />
            <h2>精选梦境</h2>
            {!apps.length && <p>暂无已上架的梦境。</p>}
            {apps.map((x) => (
              <Switch
                key={x.id}
                checked={x.recommended}
                label={x.title}
                onChange={(_, v) =>
                  run(async () => {
                    await rpc("recommend", { dream: x.id, enabled: v.checked });
                    await refreshCatalog();
                  })
                }
              />
            ))}
            <Reports admin run={run} />
          </>
        )}
        {section === "policy" && (
          <>
            <LoginPolicy run={run} />
            <OfflinePolicy run={run} />
            <LegalEditor />
            <LegalRights admin />
            <DeviceRecovery key={account.id} account={account} />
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
            <FunctionSettings run={run} />
            <ConnectorSettings payer="instance" />
            <ForgePanel run={run} />
            <BuildPolicy run={run} />
          </>
        )}
        {section === "storage" && (
          <>
            <StoragePanel policy={sharedPolicy} onPolicy={setSharedPolicy} />
            <div className="row">
              <h3>记录历史</h3>
              <Button onClick={() => run(refreshStorage)}>刷新记录历史</Button>
            </div>
            <p>梦境记录逻辑字节数，含历史版本，未扣除重复数据。</p>
            {usage.map((u) => (
              <div key={u.traveler + u.dream} className="panel">
                旅者 {u.traveler}
                <br />
                梦境 {u.dream}
                <br />
                {Number(u.bytes).toLocaleString()} B
              </div>
            ))}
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
