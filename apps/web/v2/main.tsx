import {
  Button,
  FluentProvider,
  Select,
  Spinner,
  Switch,
  webDarkTheme,
  webLightTheme,
} from "@fluentui/react-components";
import {
  AppsRegular,
  CodeRegular,
  GridRegular,
  HomeRegular,
  PersonRegular,
  SettingsRegular,
  WeatherMoonRegular,
  WeatherSunnyRegular,
} from "@fluentui/react-icons";
import { type ReactNode, useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  type Account,
  type Listing,
  type LoginMethod,
  type LoginPolicy as Policy,
  client,
} from "../../../platform/sdk/src/client";
import { manifestVersion, protocolVersion, sdkVersion } from "../../../platform/sdk/src/index";
import { AutomationPanel } from "./AutomationPanel";
import { Creator } from "./Creator";
import { LegalEditor } from "./LegalEditor";
import { LegalNotice, acknowledged, prepareNotice } from "./LegalNotice";
import { LegalRights } from "./LegalRights";
import { AgreementPanel, type Policy as PublishedPolicy } from "./LegalView";
import { Reports } from "./ListingPanel";
import { OfflinePolicy } from "./Offline";
import { PushSettings } from "./PushSettings";
import { DelegatedRecovery, History } from "./RecoveryPanel";
import { StoragePanel } from "./StoragePanel";
import { VisitPanel } from "./VisitPanel";
import theme from "./art/fluent-v9.json";
import logo from "./art/icon.svg";
import { hostPlatform, hotelReachable, native, post, rpc, windowsClient } from "./connection";
import { deviceShape } from "./environment";
import statement from "./legal/notice.md?raw";
import { formatNotice, labels } from "./legal/statement";
import { LoginMethods, methods } from "./modes";
import { NativeEntry } from "./native";
import "./art/daydream.css";
import "./hotel.css";
import "./art/stage.css";
import { Accounts, accountSignedOut, syncAccount } from "./Accounts";
import { BuildPolicy } from "./BuildPolicy";
import { ConnectorSettings, FunctionSettings } from "./CloudPanel";
import { DeviceRecovery, Devices } from "./Devices";
import { EditionPolicy } from "./EditionPolicy";
import { ForgePanel } from "./ForgePanel";
import { PolicyPanel } from "./PolicyPanel";
import { PrivacyPanel } from "./PrivacyPanel";
import { Prompt } from "./Prompt";
import { ProtocolPanel } from "./ProtocolPanel";
import { TransferPanel } from "./TransferPanel";
import { scopeOf, watch } from "./launch";
import { Workspace } from "./runtime";
import { Dreams } from "./shelf";
import { Background } from "./view";

type Product = keyof typeof labels;
const product = import.meta.env.VITE_PRODUCT as Product;
const title = labels[product];
const version = import.meta.env.VITE_BUILD_VERSION === "0.2.1-preview" ? "0.2.1-preview" : "0.2.1";
if (!title) throw Error("Unknown product");
document.title = version.endsWith("preview") ? `${title} Preview` : title;
const key = `ddh.${product}.notice`;
const api = client(rpc);
let preferences: Record<string, string> = {};
let saved = Promise.resolve();
const read = (name: string) => {
  if (native) return preferences[name] ?? null;
  try {
    return localStorage.getItem(name);
  } catch {
    return null;
  }
};
const save = (name: string, value: string) => {
  if (native) {
    preferences[name] = value;
    saved = saved
      .then(() => post("preferences", { name, value }))
      .catch(() => {
        window.dispatchEvent(new Event("ddh-preference-error"));
      });
    return;
  }
  try {
    localStorage.setItem(name, value);
  } catch {
    /* ephemeral profile */
  }
};
const button = {
  traveler: ["我的美梦", "梦境大厅", "旅者档案"],
  studio: ["梦境管理", "梦境调试", "旅者档案"],
  admin: ["酒店管理", "旅者档案"],
}[product];
const notice = formatNotice(statement, product, version);
type Prepared = Awaited<ReturnType<typeof prepareNotice>>;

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
      {stored && (
        <Button disabled={pending} onClick={resetNotice}>
          下次启动重新提示
        </Button>
      )}
      {result && <output>{result}</output>}
    </section>
  );
}

function Settings({
  prepared,
  run,
  account,
  logout,
  appearance,
}: { prepared: Prepared; run: Run; account: Account; logout: () => void; appearance: ReactNode }) {
  const cats = ["账号与连接", "外观与动态效果", "AI 提示词", "声明与隐私"];
  if (account.product === "traveler") cats.push("设备与加密");
  if (account.product !== "admin") cats.push("举报与申诉");
  const automation = account.product === "traveler" && windowsClient && !!account.context;
  if (automation) cats.push("自动化授权");
  if (account.product !== "studio")
    cats.push(account.product === "admin" ? "推送通道" : "通知与提醒");
  const [selected, select] = useState(0);
  return (
    <div className="preferences">
      <nav aria-label="设置">
        <h2>设置</h2>
        {cats.map((v, i) => (
          <button key={v} type="button" aria-current={selected === i} onClick={() => select(i)}>
            {v}
          </button>
        ))}
      </nav>
      {selected === 0 ? (
        <section className="stack">
          <h2>{account.name}</h2>
          <Accounts me={account} />
          <VisitPanel key={account.id} account={account} />
          {account.product === "traveler" && (
            <ConnectorSettings key={account.id} payer="traveler" />
          )}
          {account.product === "traveler" && <PolicyPanel product="traveler" run={run} />}
          <p>
            当前软件　{title} {version}
          </p>
          <p>
            梦境 SDK　{sdkVersion} · 通信协议 {protocolVersion} · 清单格式 {manifestVersion}
          </p>
          <p>酒店标识　{account.instance}</p>
          <p>
            酒店服务　{account.version} · {account.channel}
          </p>
          <div>
            <Button onClick={logout}>退出登录</Button>
          </div>
        </section>
      ) : selected === 1 ? (
        <section className="stack">
          <h2>外观与动态效果</h2>
          {appearance}
        </section>
      ) : selected === 2 ? (
        <Prompt
          automation={automation}
          key={JSON.stringify([account.instance, account.id, account.context])}
          product={account.product}
          version={version}
        />
      ) : selected === 4 && account.product === "traveler" ? (
        <Devices key={account.id} account={account} />
      ) : cats[selected] === "自动化授权" && automation ? (
        <AutomationPanel
          key={JSON.stringify([account.instance, account.id, account.context])}
          account={account}
        />
      ) : ["通知与提醒", "推送通道"].includes(cats[selected] ?? "") ? (
        <PushSettings key={account.id} account={account} />
      ) : cats[selected] === "举报与申诉" ? (
        account.disconnected ? (
          <p>请连接酒店后再查看处理结果。</p>
        ) : (
          <Reports run={run} />
        )
      ) : (
        <div className="stack">
          {account.product === "traveler" && <PrivacyPanel key={account.id} />}
          {!account.disconnected && <LegalRights key={`rights${account.id}`} />}
          {!account.disconnected && <AgreementPanel key={account.id} onWithdraw={logout} />}
          <NoticeDetails prepared={prepared} />
        </div>
      )}
    </div>
  );
}
type Run = (fn: () => Promise<unknown>) => void;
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
function Admin({ run, account }: { run: Run; account: Account }) {
  const [apps, list] = useState<Listing[]>([]);
  const [usage, report] = useState<{ traveler: string; dream: string; bytes: number }[]>([]);
  const refresh = useCallback(async () => {
    list(await api.catalog());
    report(await rpc("storage"));
  }, []);
  useEffect(() => run(refresh), [refresh, run]);
  return (
    <div className="stack">
      <LegalEditor />
      <LegalRights admin />
      <LoginPolicy run={run} />
      <OfflinePolicy run={run} />
      <FunctionSettings run={run} />
      <ConnectorSettings payer="instance" />
      <TransferPanel />
      <Reports admin run={run} />
      <DeviceRecovery key={account.id} account={account} />
      <ForgePanel run={run} />
      <BuildPolicy run={run} />
      <PolicyPanel product="admin" run={run} />
      <ProtocolPanel run={run} refresh={refresh} />
      <EditionPolicy apps={apps} run={run} refresh={refresh} />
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
              await refresh();
            })
          }
        />
      ))}
      <StoragePanel />
      <h3>记录历史</h3>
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
      <History run={run} />
    </div>
  );
}
function Auth({ onChange }: { onChange: (a: Account | null) => void }) {
  const [policy, readPolicy] = useState<PublishedPolicy>();
  const [available, setMethods] = useState<ReturnType<typeof methods>>([]);
  const [busy, wait] = useState(true);
  const [error, fail] = useState("");
  const attempt = useCallback(async () => {
    wait(true);
    fail("");
    try {
      const res = await fetch("./client/info", {
        redirect: "error",
        credentials: "omit",
        cache: "no-store",
      });
      const info = await res.json();
      if (!res.ok || info.product !== product) throw Error("CONNECTION");
      readPolicy(info.legal);
      setMethods(methods(info.modes));
      onChange(await api.account());
    } catch (e) {
      if (!(e instanceof Error && e.message === "SIGNED_OUT"))
        fail("暂时无法连接这家酒店，请核对服务状态后重试。");
    } finally {
      wait(false);
    }
  }, [onChange]);
  useEffect(() => {
    void attempt();
  }, [attempt]);
  return (
    <>
      <h1>欢迎抵达{title}</h1>
      <p>向云海深处，再走一步。</p>
      {busy ? (
        <Spinner label="正在连接酒店" />
      ) : error ? (
        <>
          <p role="alert">{error}</p>
          <Button onClick={attempt}>重新连接</Button>
        </>
      ) : (
        <LoginMethods policy={policy} available={available} onChange={onChange} reset={attempt} />
      )}
    </>
  );
}
function Hotel({ prepared }: { prepared: Awaited<ReturnType<typeof prepareNotice>> }) {
  const [night, dark] = useState(() =>
    read("ddh.tone")
      ? read("ddh.tone") === "night"
      : matchMedia("(prefers-color-scheme:dark)").matches,
  );
  const [motion, animate] = useState(() => read("ddh.motion") ?? "play");
  const [unsaved, warn] = useState(false);
  useEffect(() => {
    const failed = () => warn(true);
    window.addEventListener("ddh-preference-error", failed);
    return () => window.removeEventListener("ddh-preference-error", failed);
  }, []);
  const [seen, accept] = useState(
    () =>
      acknowledged(prepared, read(key)) ||
      (native &&
        hostPlatform === "android" &&
        acknowledged(prepared, preferences.launchNotice ?? null)),
  );
  const [me, identify] = useState<Account | null>(null);
  const [launch, request] = useState(0);
  useEffect(
    () => (seen && product === "traveler" ? watch(() => request((v) => v + 1)) : undefined),
    [seen],
  );
  useEffect(() => (seen ? syncAccount(me) : undefined), [me, seen]);
  const [page, go] = useState(0);
  const [mini, shrink] = useState(false);
  const [msg, set] = useState("");
  const [{ width, height }, resize] = useState({ width: innerWidth, height: innerHeight });
  useEffect(() => {
    const update = () => resize({ width: innerWidth, height: innerHeight });
    window.addEventListener("resize", update);
    return () => window.removeEventListener("resize", update);
  }, []);
  const [query, setQuery] = useState(location.search);
  useEffect(() => {
    if (!import.meta.env.DEV) return;
    const update = () => setQuery(location.search);
    window.addEventListener("ddh-simulation", update);
    return () => window.removeEventListener("ddh-simulation", update);
  }, []);
  const sim = import.meta.env.DEV ? new URLSearchParams(query) : null;
  const touch = sim?.get("input")
    ? sim.get("input") !== "pointer"
    : matchMedia("(pointer:coarse)").matches;
  const layout = sim?.get("layout") || deviceShape();
  const small = mini || width < 760;
  const run: Run = useCallback((fn) => {
    set("");
    void fn().catch((e) => {
      if (!native && ["ACCOUNT_CHANGED", "SIGNED_OUT"].includes(e.message)) {
        location.reload();
        return;
      }
      if (e.message === "SIGNED_OUT") {
        identify(null);
        go(0);
      }
      set(
        (
          {
            DATA_MIGRATION_REQUIRED:
              "目标版本与数据结构不兼容。请在造梦空间用声明了逆向迁移的签名版本预演，确认迁移后再试。",
            DATA_WRITES_BUSY: "梦境数据正在写入。请等写入完成后再试。",
            INVALID_LISTING: "请核对展示资料、图片大小及格式。",
            STALE_LISTING: "资料或审核状态已改变，请刷新后重新核对。",
            STALE_REVIEW: "这条评价已经改变，请重新读取。",
            ALREADY_REPORTED: "同一内容已有待处理的提交。",
            REPORT_LIMIT: "本小时提交次数已达上限，请稍后再试。",
            OFFLINE: "当前只有本机功能可用，请先重新连接酒店。",
            OFFLINE_EXPIRED: "离线授权已过期，请联网复验。",
            OFFLINE_INTEGRITY: "离线包未通过校验，请联网重新下载。",
            OFFLINE_LIMIT: "本机最多保留 32 个离线包，请先移除不再使用的包。",
            OFFLINE_DISABLED: "当前酒店或梦境尚未开放离线使用。",
            STALE_OFFLINE_POLICY: "其他管理员已修改离线策略，请重新读取。",
            LOCAL_STORAGE_UNAVAILABLE: "无法访问本机数据，请检查账号的保留设置。",
            PROTOCOL_REVIEW_STALE: "影响范围或设置已变化，请重新读取协议并预览。",
            PROTOCOL_HELD: "酒店已安全停用此协议，请联系酒店管理员。",
            PROTOCOL_DISABLED: "酒店未开启此协议，请联系酒店管理员。",
            PROTOCOL_INCOMPATIBLE: "当前宿主不支持此通信协议，请检查客户端更新。",
            MANIFEST_INCOMPATIBLE: "请更新客户端以支持此清单格式。",
            VERSION_REVOKED: "此版本已撤销，请在大厅查看可用版本。",
            POLICY_NOT_PUBLISHED: "尚未发布有效条款。请先在条款管理中核对并发布适用版本。",
            LEGAL_REVIEW_STALE: "条款或资料已更新，请重新核对。",
            DREAM_TERMS_REQUIRED: "请在梦境详情中核对当前协议，再决定是否打开。",
            LEGAL_LOGIN_REQUIRED: "酒店条款已更新或撤回，请退出后重新登录。",
            UNKNOWN_PACKAGE: "此版本已下架或不可用。请返回梦境大厅刷新，查看是否有可用版本。",
            UPDATE_REQUIRED: "梦境需要更新，请先保存草稿。",
            SDK_INCOMPATIBLE: "当前设备或窗口不满足梦境的运行要求，请查看详情。",
            WINDOW_REQUIRED: "此梦境需要独立窗口，请允许弹出窗口并重试。",
            ALREADY_RUNNING: "梦境已在其他窗口打开，请查看原窗口。",
            LOCKS_UNAVAILABLE: "当前浏览器无法协调多个窗口，请使用支持安全连接的浏览器。",
            CLOSE_TO_CHANGE: "此梦境正在运行。请先保存并关闭，再修改授权。",
            SHORTCUT_UNAVAILABLE: "无法请求桌面快捷方式，请检查启动器是否支持。",
            SHORTCUT_FAILED: "无法写入快捷方式。请检查桌面是否已有同名文件和文件夹权限。",
            APPROVAL_REQUIRED: "这项能力需要在酒店申请。",
            STALE_POLICY: "策略已变化，请重新读取后再提交。",
            CAPABILITY_DISABLED: "酒店未向当前对象开放这项能力。",
            INVALID_POLICY: "请核对范围、编号和额度。",
            POLICY_DENIED: "酒店或梦境的访问规则不允许这项操作。",
            QUOTA_EXCEEDED: "记录存储额度不足。",
            DEADLINE: "更新期限无效，请选择未来且早于原期限的时间。",
            OLD_EDITION_REQUIRED: "请选择已发布的旧版梦境。",
            WRITE_CONFLICT: "数据已变化，请刷新后重试。",
            REAUTH_REQUIRED: "请重新登录后再执行此操作。",
            STALE_LOGIN_POLICY: "其他管理员已修改认证方式，请重新读取。",
            ADMIN_LOCKOUT: "请保留至少一种后台已部署的认证方式。",
            REVIEW_REQUIRED: "数据、范围或授权已变化，请重新预演回档。",
            DENIED: "无权执行这项操作。",
            INVALID_SOURCE: "请核对仓库来源和项目资料。",
            ORIGIN_DENIED: "无法核验导入资格或来源。请核对酒店信任设置、梦境创建者和公开状态。",
            ORIGIN_CONFLICT: "请刷新项目，核对来源凭据、固定提交、包摘要和路由是否一致。",
            INVALID_ORIGIN: "请提供完整的来源凭据，不要添加其他信息。",
            SLUG_TAKEN: "该路由短名已被使用，请换一个。",
            INVALID_SLUG: "路由短名仅支持小写英文字母、数字和短横线。",
            UNVERIFIED_BUILD: "构建签名校验失败，请核对来源与签名公钥。",
            INVALID_COMMIT: "请提供完整的小写提交摘要。",
            FORGE_DISABLED: "酒店尚未启用 Forgejo。",
            FORGE_UNAVAILABLE: "暂时无法读取 Forgejo，请稍后再试。",
            SOURCE_NOT_AVAILABLE: "无法匿名读取此提交，请核对仓库的公开状态后再试。",
            SOURCE_CHANGED: "此提交的内容与构建时不同，请核对来源并重新构建。",
            SOURCE_RECHECK_REQUIRED: "缺少构建时的源码记录，请用新提交重新构建。",
            SOURCE_BUSY: "酒店正在核对其他来源，请稍后再试。",
            SOURCE_DENIED: "无法核实仓库身份或读取权限，请联系酒店管理员。",
            PRIVATE_APPROVAL_REQUIRED: "请先获得此梦境的私库发布许可。",
            PRIVATE_PUBLICATION_DENIED: "当前策略不允许此私库操作，请刷新许可。",
            STALE_FORGE_POLICY: "策略或源码快照有变，请刷新许可并重新核对构建。",
            REQUEST_PENDING: "此提交已有待审申请。",
            FORGE_DECISION_CONFLICT: "审批记录已有变动，请刷新许可。",
          } as Record<string, string>
        )[e.message] ?? "操作未完成，请检查连接、输入和权限。",
      );
    });
  }, []);
  const [reconnecting, connect] = useState(false);
  const offline = !!me?.disconnected;
  const reconnect = useCallback(() => {
    if (!offline || reconnecting) return;
    connect(true);
    run(async () => {
      try {
        identify(await rpc<Account>("me", { reconnect: true }));
      } finally {
        connect(false);
      }
    });
  }, [offline, reconnecting, run]);
  useEffect(() => {
    if (!native || !me || product !== "traveler") return;
    if (offline) {
      window.addEventListener("online", reconnect);
      return () => window.removeEventListener("online", reconnect);
    }
    const disconnect = () => {
      if (hotelReachable() === false) {
        identify({ ...me, disconnected: true });
        run(async () => {
          const account = await rpc<Account>("me");
          identify(account);
        });
      }
    };
    disconnect();
    window.addEventListener("hotel-connection", disconnect);
    return () => window.removeEventListener("hotel-connection", disconnect);
  }, [me, offline, reconnect, run]);
  const appearance = (
    <div className="row">
      {unsaved && <output>未能保存本机偏好，下次打开时可能需要重新选择。</output>}
      <Button
        appearance="subtle"
        icon={
          night ? (
            <WeatherSunnyRegular key="WeatherSunnyRegular" />
          ) : (
            <WeatherMoonRegular key="WeatherMoonRegular" />
          )
        }
        onClick={() => {
          save("ddh.tone", night ? "day" : "night");
          dark(!night);
        }}
      >
        {night ? "云海酒店" : "星轨夜车"}
      </Button>
      <Select
        aria-label="背景动效"
        value={motion}
        onChange={(e) => {
          animate(e.target.value);
          save("ddh.motion", e.target.value);
        }}
      >
        <option value="play">动态场景</option>
        <option value="pause">暂停动画</option>
        <option value="off">关闭背景</option>
      </Select>
    </div>
  );
  const icons =
    product === "admin"
      ? [<SettingsRegular key="SettingsRegular" />, <PersonRegular key="PersonRegular" />]
      : [
          product === "studio" ? (
            <GridRegular key="GridRegular" />
          ) : (
            <HomeRegular key="HomeRegular" />
          ),
          product === "studio" ? (
            <CodeRegular key="CodeRegular" />
          ) : (
            <AppsRegular key="AppsRegular" />
          ),
          <PersonRegular key="PersonRegular" />,
        ];
  return (
    <FluentProvider
      theme={night ? { ...webDarkTheme, ...theme.night } : { ...webLightTheme, ...theme.day }}
      data-ddh=""
      data-tone={night ? "night" : "day"}
      data-type={sim?.get("density") || (touch ? "touch" : "compact")}
      data-layout={layout}
      className="sky"
    >
      {!me ? (
        <main className="arrival">
          <Background night={night} motion={!seen ? "pause" : motion} />
          <div className="entry">
            <div className="brand">
              <img src={logo} alt="星轨云鲸" />
              {title}
            </div>
            {!seen ? (
              <LegalNotice
                notice={prepared}
                web={!native}
                android={hostPlatform === "android"}
                continueToApp={(record) => {
                  if (record) save(key, record);
                  accept(true);
                }}
              />
            ) : native ? (
              <NativeEntry onChange={identify} />
            ) : (
              <>
                <Auth onChange={identify} />
                <Accounts />
              </>
            )}
            {seen && product === "admin" && native && <TransferPanel offline />}
            {seen && appearance}
          </div>
        </main>
      ) : (
        <Workspace
          key={scopeOf(me)}
          me={me}
          launch={launch}
          accounts={() => go(button.length - 1)}
          layout={layout}
          width={width}
          height={height}
          insets={sim?.get("insets") === "notch"}
          simulation={sim?.get("mode") ?? ""}
        >
          {(launcher) => (
            <div className={`shell ${small ? "mini" : ""}`}>
              <nav aria-label="主导航" className="rail">
                <button
                  className="mark"
                  type="button"
                  aria-label="星轨云鲸，收放侧栏"
                  aria-expanded={!small}
                  onClick={() => shrink(!mini)}
                >
                  <img src={logo} alt="" />
                  <span>{title}</span>
                </button>
                {button.map((v, i) => (
                  <button
                    type="button"
                    key={v}
                    aria-label={v}
                    title={v}
                    aria-current={page === i ? "page" : undefined}
                    onClick={() => {
                      set("");
                      go(i);
                    }}
                  >
                    {icons[i]}
                    <span>{v}</span>
                  </button>
                ))}
              </nav>
              <main key={page} className="content">
                <header>
                  <h1>{button[page]}</h1>
                </header>
                {offline && (
                  <div className="row">
                    <output>酒店暂时离线，仅显示已下载的梦境。</output>
                    <Button onClick={reconnect} disabled={reconnecting}>
                      {reconnecting ? "正在连接" : "重新连接"}
                    </Button>
                  </div>
                )}
                {msg && <p role="alert">{msg}</p>}
                {product === "admin" && "setupOnly" in me && me.setupOnly === true ? (
                  <section className="stack">
                    <p>请先核对并发布酒店条款，然后退出并重新登录。发布前其他管理功能暂不可用。</p>
                    <LegalEditor />
                    <Button
                      onClick={() =>
                        run(async () => {
                          await post("logout");
                          accountSignedOut();
                          go(0);
                          identify(null);
                        })
                      }
                    >
                      退出登录
                    </Button>
                  </section>
                ) : page === button.length - 1 ? (
                  <Settings
                    prepared={prepared}
                    run={run}
                    account={me}
                    appearance={appearance}
                    logout={() =>
                      run(async () => {
                        await post("logout");
                        accountSignedOut();
                        go(0);
                        identify(null);
                      })
                    }
                  />
                ) : product === "studio" ? (
                  <>
                    {page === 0 && <DelegatedRecovery run={run} />}
                    <Creator
                      key={JSON.stringify([me.instance, me.id, me.context])}
                      hotel={me.instance}
                      debug={page === 1}
                      run={run}
                      history={(dream) => <History key={dream} dream={dream} run={run} />}
                    />
                  </>
                ) : product === "admin" ? (
                  <Admin run={run} account={me} />
                ) : (
                  <Dreams
                    key={offline ? "offline" : "connected"}
                    launcher={launcher}
                    account={me}
                    onAccount={identify}
                    run={run}
                    lobby={page === 1}
                    visit={() => go(1)}
                  />
                )}
              </main>
            </div>
          )}
        </Workspace>
      )}
    </FluentProvider>
  );
}
async function start() {
  // Keep interactive controls off-screen while the bundled CJK font is still blank.
  const typeface = document.fonts.load('400 16px "DDH Sans"', "白日梦酒店").catch(() => []);
  const ready = Promise.race([
    typeface,
    new Promise<void>((resolve) => window.setTimeout(resolve, 4000)),
  ]);
  if (native) preferences = await post("preferences").catch(() => ({}));
  const prepared = await prepareNotice(product, version, notice);
  await ready;
  createRoot(document.getElementById("root")!).render(<Hotel prepared={prepared} />);
}
void start();
