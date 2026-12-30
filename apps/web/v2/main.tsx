import {
  Button,
  Field,
  FluentProvider,
  Select,
  Spinner,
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
} from "@fluentui/react-icons";
import { Suspense, lazy, useCallback, useEffect, useMemo, useState } from "react";
import { type Account, client } from "../../../platform/sdk/src/client";
import { Accounts, accountSignedOut, syncAccount } from "./Accounts";
import { type ConnectionDraft, ConnectionForm } from "./ConnectionForm";
import { useHotelBack } from "./HotelBack";
import { LegalNotice, acknowledged } from "./LegalNotice";
import type { Policy as PublishedPolicy } from "./LegalView";
import theme from "./art/fluent-v9.json";
import logo from "./art/icon.svg";
import { browserBackend, setBrowserRoute } from "./browser/connection";
import {
  hostPlatform,
  hotelReachable,
  native,
  post,
  webInfo as readWebInfo,
  rpc,
} from "./connection";
import { deviceShape } from "./environment";
import {
  type Prepared,
  clear,
  key,
  preferences,
  product,
  read,
  save,
  title,
  version,
} from "./hotelStartup";
import { type Launcher, scopeOf, watch } from "./launch";
import { LoginMethods, methods } from "./modes";
import { Background } from "./view";
import { type WebSite, choices, validWebSite } from "./web-login";
import "./art/daydream.css";
import "./hotel.css";
import { DeviceNotices } from "./DeviceNotices";
import "./runtime.css";
import "./art/stage.css";

const lightTheme = { ...webLightTheme, ...theme.day };
const darkTheme = { ...webDarkTheme, ...theme.night };

const isAdmin = import.meta.env.VITE_PRODUCT === "admin";
const isStudio = import.meta.env.VITE_PRODUCT === "studio";
const isTraveler = !isAdmin && !isStudio;

const SettingsView = lazy(() =>
  import("./SettingsView").then((m) => ({ default: m.SettingsView })),
);
const NativeEntry = lazy(() => import("./native").then((m) => ({ default: m.NativeEntry })));
const AdminView = isAdmin
  ? lazy(() => import("./AdminView").then((m) => ({ default: m.AdminView })))
  : null;
const LegalEditor = isAdmin
  ? lazy(() => import("./LegalEditor").then((m) => ({ default: m.LegalEditor })))
  : null;
const TransferPanel = isAdmin
  ? lazy(() => import("./TransferPanel").then((m) => ({ default: m.TransferPanel })))
  : null;
const StudioView = isStudio
  ? lazy(() => import("./StudioView").then((m) => ({ default: m.StudioView })))
  : null;
const TravelerWorkspace = isTraveler
  ? lazy(() => import("./TravelerView").then((m) => ({ default: m.TravelerWorkspace })))
  : null;
const TravelerDreams = isTraveler
  ? lazy(() => import("./TravelerView").then((m) => ({ default: m.TravelerDreams })))
  : null;

const api = client(rpc);
const button = {
  traveler: ["我的美梦", "梦境大厅", "旅者档案"],
  studio: ["梦境管理", "梦境调试", "旅者档案"],
  admin: ["酒店管理", "旅者档案"],
}[product];

const ERROR_MESSAGES: Record<string, string> = {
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
  LOCAL_QUOTA: "本机存储配额不足。请删除不再需要的本机数据，或改用较小的文件。",
  LOCAL_DISK_SPACE: "本机剩余空间不足，请释放空间后重试。",
  RECOVERY_RESOURCE_LIMIT:
    "本次恢复所需的资源超出当前预算。请等其他恢复任务结束后重试，或使用资源充足的设备。",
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
  HIGHER_PRIVILEGE_REQUIRED: "权限与永久免提醒仅可在独立更高层级管理界面修改。",
  LOCAL_PERMISSION_DENIED: "当前登录未开启该本机权限，请在独立更高层级界面核对。",
  WEB_CAPABILITY_DISABLED: "本次登录未启用这项站点能力。请先核对运营者开放范围及登录确认时的选择。",
  CONNECTION_EXPIRED: "临时连接已经失效，请重新核对连接设置。",
  CONNECTION_ROUTE: "无法沿用这个账号的酒店连接。请核对代理、请求头和路由 Cookie。",
  LOCAL_CONFIRMATION_REQUIRED: "请在独立确认窗口核对本次登录。",
  LOGIN_PERMISSION_DENIED: "当前登录未开启该云端权限，请在独立更高层级界面核对。",
  SYNC_KEY_UNAVAILABLE: "酒店暂时无法提供云端隐私缓存密钥，其他读取方式仍可单独授权。",
  SYNC_CACHE_EMPTY: "此对象没有可用缓存，请先联网完成同步。",
  SYNC_CACHE_LIMIT: "同步未完成，缓存已超过本机容量限制。请缩小同步范围。",
  SYNC_ITEM_LIMIT: "同步未完成，存在超过同步大小限制的项目。请联网读取。",
  SYNC_PULL_INCOMPLETE: "同步未完成，请重新联网同步。本地草稿已保留。",
  SYNC_KEY_REQUIRED: "读取此隐私缓存需要单独授权。",
  SYNC_KEY_UNCONFIGURED: "当前酒店尚未配置同步密钥服务，请联系酒店管理员。",
  SYNC_KEY_CORRUPT: "同步密钥数据校验失败或已损坏，请核对设备信任并重新同步。",
  MLS_EPOCH_CONFLICT: "加密会话版本已更新，正在同步最新状态，请稍后重试。",
  PASSWORD_WRAPPED_UNREADABLE: "无法解密已保存的加密凭据，请核对口令或重新设置。",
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
};

export function errorMessage(code: string): string {
  return ERROR_MESSAGES[code] ?? "操作未完成，请检查连接、输入和权限。";
}

type Run = (fn: () => Promise<unknown>) => void;
type ToneChoice = "system" | "day" | "night";

function readTone(): ToneChoice {
  const stored = read("ddh.tone");
  return stored === "day" || stored === "night" ? stored : "system";
}

export function syncThemeColor(night: boolean) {
  if (typeof document === "undefined" || !document.head) return;
  for (const el of Array.from(document.head.querySelectorAll('meta[name="theme-color"][media]'))) {
    el.remove();
  }
  let meta = document.head.querySelector('meta[name="theme-color"]') as HTMLMetaElement | null;
  if (!meta) {
    meta = document.createElement("meta");
    meta.name = "theme-color";
    document.head.appendChild(meta);
  }
  meta.content = night ? theme.night.colorNeutralBackground2 : theme.day.colorNeutralBackground2;
}

type WebInfo = { channel?: string; hasAccounts?: boolean; loaded: boolean };

function Auth({
  onChange,
  onInfo,
}: { onChange: (a: Account | null) => void; onInfo?: (info: WebInfo) => void }) {
  const [policy, readPolicy] = useState<PublishedPolicy | null>();
  const [site, setSite] = useState<WebSite>();
  const [route, setRoute] = useState<{ id: string; expiresAt: number }>();
  const [editing, edit] = useState(false);
  const [otherEntry, setOtherEntry] = useState<string>();
  const hotels = site ? choices(site) : [];
  const other = hotels.find((hotel) => hotel.entry === otherEntry);
  const [probing, probe] = useState(false);
  const [connectionError, showConnectionError] = useState("");
  const [waiting, setWaiting] = useState(false);
  const [available, setMethods] = useState<ReturnType<typeof methods>>([]);
  const [busy, wait] = useState(true);
  const [error, fail] = useState("");
  const attempt = useCallback(async () => {
    wait(true);
    fail("");
    try {
      const info = await readWebInfo();
      if (!validWebSite(info) || info.product !== product) throw Error("CONNECTION");
      setSite(info);
      setOtherEntry(undefined);
      setRoute(undefined);
      edit(false);
      setWaiting(false);
      readPolicy(info.legal ?? null);
      setMethods(methods(info.modes));
      onInfo?.({
        channel: typeof info.channel === "string" ? info.channel : undefined,
        hasAccounts: typeof info.hasAccounts === "boolean" ? info.hasAccounts : undefined,
        loaded: true,
      });
      if (info.authenticated !== false) {
        try {
          const account = await api.account();
          onChange(account);
        } catch (err) {
          if (!(err instanceof Error && err.message === "SIGNED_OUT")) throw err;
        }
      }
    } catch (e) {
      onInfo?.({ loaded: true });
      if (!(e instanceof Error && e.message === "SIGNED_OUT"))
        fail("暂时无法连接这家酒店，请核对服务状态后重试。");
    } finally {
      wait(false);
    }
  }, [onChange, onInfo]);
  useEffect(() => {
    void attempt();
  }, [attempt]);
  const resetLogin = useCallback(
    (reason = "") => {
      if (!route) return void attempt();
      // The gateway retires the probe on cancellation. Never retry its id or
      // silently substitute the site's connection for the user's selection.
      if (site?.architecture === "browser") void setBrowserRoute(undefined);
      setRoute(undefined);
      setWaiting(false);
      showConnectionError(`${reason}请重新填写连接参数或粘贴邀请，核对后再连接酒店。`);
      edit(true);
    },
    [route, site, attempt],
  );
  useEffect(() => {
    if (!route || waiting || editing) return;
    const timer = window.setTimeout(
      () => resetLogin("本次连接已过期。"),
      Math.max(0, route.expiresAt - Date.now()),
    );
    return () => window.clearTimeout(timer);
  }, [route, waiting, editing, resetLogin]);
  async function connect(draft: ConnectionDraft) {
    if (!site || probing) return;
    probe(true);
    showConnectionError("");
    setRoute(undefined);
    try {
      const answer = await post("connection", draft);
      if (
        answer?.instance !== site.instance ||
        answer?.product !== product ||
        !Number.isSafeInteger(answer?.expires) ||
        typeof answer?.route !== "string" ||
        !/^[A-Za-z0-9_-]{43}$/.test(answer.route)
      )
        throw Error("CONNECTION_ENTRY");
      if (site.architecture === "browser") await setBrowserRoute(answer.route);
      setRoute({ id: answer.route, expiresAt: answer.expires * 1000 });
      readPolicy(answer.legal ?? null);
      setMethods(methods(answer.modes));
      edit(false);
    } catch (e) {
      const code = e instanceof Error ? e.message : "";
      showConnectionError(
        code === "CONNECTION_ENTRY" || code === "INSTANCE_CHANGED"
          ? "入口与此站点登记的酒店不一致，请核对后再连接。"
          : code === "CONNECTION_PRODUCT"
            ? "所选路由与当前产品不一致。"
            : "这组配置无法连接到酒店，请检查代理、请求头和路由 Cookie。已有账号未更改。",
      );
    } finally {
      probe(false);
    }
  }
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
      ) : site ? (
        <>
          <p>
            {site.architecture === "browser"
              ? "酒店本地后端在此浏览器中运行。"
              : "兼容性 Web 在站点服务器运行本地模块，发送给模块的内容将离开此浏览器。"}
          </p>
          {site.webIsolation === "firefox-container" && (
            <p>此站点需要使用 Firefox 和酒店独立认证扩展，在隔离容器中登录并确认权限。</p>
          )}
          {site.site === "universal" && !waiting && (
            <details>
              <summary>
                选择酒店 · 当前为 <bdi>{site.connection.entry}</bdi>
              </summary>
              {hotels.length === 0 ? (
                <p>运营者目前只开放这一家酒店。</p>
              ) : (
                <>
                  <p>其他酒店会在新窗口打开。此页保留已填内容，登录凭据与邀请不会随链接转交。</p>
                  <ul>
                    {hotels.map((hotel) => (
                      <li key={hotel.instance}>
                        <a href={hotel.site} target="_blank" rel="noopener noreferrer">
                          <bdi>{hotel.name}</bdi> · <bdi>{hotel.entry}</bdi>
                        </a>
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </details>
          )}
          {editing ? (
            <>
              <ConnectionForm
                architecture={site.architecture}
                connection={site.connection}
                site={site.site}
                onConnect={connect}
                onOtherEntry={setOtherEntry}
                onClearOtherEntry={() => setOtherEntry(undefined)}
                busy={probing}
                error={connectionError}
              />
              {otherEntry && (
                <div aria-live="polite">
                  {other ? (
                    <>
                      <p>
                        邀请指向另一家已准入酒店 <bdi>{other.name}</bdi>（<bdi>{other.entry}</bdi>
                        ）。
                        已填内容会保留在本页。新窗口不会接收邀请和登录凭据，请核对目标后再粘贴邀请。
                      </p>
                      <a href={other.site} target="_blank" rel="noopener noreferrer">
                        在新窗口打开 <bdi>{other.site}</bdi>
                      </a>
                    </>
                  ) : (
                    <p>邀请中的酒店不在此站点的准入名单内。已保留当前填写内容。</p>
                  )}
                </div>
              )}
              <Button disabled={probing} onClick={() => void attempt()}>
                放弃本次修改，返回原登录页
              </Button>
            </>
          ) : (
            <>
              {!waiting && (
                <div className="row">
                  <Button
                    onClick={() => {
                      showConnectionError("");
                      edit(true);
                    }}
                  >
                    {site.architecture === "browser" ? "连接设置与邀请" : "站点到酒店的连接与邀请"}
                  </Button>
                  {route && <output>已核对本次连接，登录成功后绑定账号。</output>}
                </div>
              )}
              <LoginMethods
                policy={policy}
                available={available}
                onChange={onChange}
                reset={resetLogin}
                webSite={site}
                route={route?.id}
                onWaiting={setWaiting}
              />
            </>
          )}
        </>
      ) : null}
    </>
  );
}
export function Hotel({ prepared }: { prepared: Prepared }) {
  const [toneChoice, setToneChoice] = useState<ToneChoice>(readTone);
  const [systemNight, setSystemNight] = useState(() =>
    typeof matchMedia === "function" ? matchMedia("(prefers-color-scheme: dark)").matches : false,
  );
  const [osReducedMotion, setOsReducedMotion] = useState(() =>
    typeof matchMedia === "function"
      ? matchMedia("(prefers-reduced-motion: reduce)").matches
      : false,
  );
  useEffect(() => {
    if (typeof matchMedia !== "function") return;
    const query = matchMedia("(prefers-color-scheme: dark)");
    const sync = (event?: MediaQueryListEvent) => {
      const stored = read("ddh.tone");
      if (stored === "day" || stored === "night") {
        setToneChoice(stored);
      } else {
        setToneChoice("system");
        setSystemNight(event ? event.matches : query.matches);
      }
    };
    sync();
    if (typeof query.addEventListener === "function") {
      query.addEventListener("change", sync);
      return () => query.removeEventListener("change", sync);
    }
    query.addListener(sync);
    return () => query.removeListener(sync);
  }, []);
  useEffect(() => {
    if (typeof matchMedia !== "function") return;
    const query = matchMedia("(prefers-reduced-motion: reduce)");
    const sync = (event?: MediaQueryListEvent) =>
      setOsReducedMotion(event ? event.matches : query.matches);
    sync();
    if (typeof query.addEventListener === "function") {
      query.addEventListener("change", sync);
      return () => query.removeEventListener("change", sync);
    }
    query.addListener(sync);
    return () => query.removeListener(sync);
  }, []);
  const night = toneChoice === "system" ? systemNight : toneChoice === "night";
  useEffect(() => {
    syncThemeColor(night);
  }, [night]);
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
  const [webInfo, setWebInfo] = useState<WebInfo>({ loaded: false });
  const [nativeChannel, setNativeChannel] = useState<string>();
  const [launch, request] = useState(0);
  useEffect(
    () => (seen && product === "traveler" ? watch(() => request((v) => v + 1)) : undefined),
    [seen],
  );
  useEffect(() => (seen ? syncAccount(me) : undefined), [me, seen]);
  const [page, go] = useState(0);
  // The one-shot hand-off belongs to one signed-in account only.
  const lobbySearch = useMemo(
    () => ({
      current: undefined as string | undefined,
      context: me?.context,
      account: me?.id,
      hotel: me?.instance,
    }),
    [me?.context, me?.id, me?.instance],
  );
  useHotelBack("page", page ? () => go(0) : undefined);
  const [mini, shrink] = useState(false);
  const [railOpen, expandRail] = useState(false);
  const [msg, set] = useState("");
  useEffect(() => {
    const ended = () => {
      if (native) set("上次登录已过期，请重新验证此账号。");
      identify(null);
      go(0);
      setWebInfo({ loaded: false });
    };
    window.addEventListener("ddh-session-ended", ended);
    return () => window.removeEventListener("ddh-session-ended", ended);
  }, []);
  const [{ width, height }, resize] = useState({ width: innerWidth, height: innerHeight });
  useEffect(() => {
    let raf = 0;
    const update = () => {
      if (raf) return;
      raf = requestAnimationFrame(() => {
        raf = 0;
        resize({ width: innerWidth, height: innerHeight });
      });
    };
    window.addEventListener("resize", update);
    return () => {
      window.removeEventListener("resize", update);
      if (raf) cancelAnimationFrame(raf);
    };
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
    : typeof matchMedia === "function" && matchMedia("(pointer:coarse)").matches;
  // Width constrains layout. It does not change a desktop or tablet into a phone.
  const previewLayout = sim?.get("layout");
  const layout =
    previewLayout && ["desktop", "tablet", "phone"].includes(previewLayout)
      ? previewLayout
      : deviceShape();
  const channel = me?.channel ?? (native ? nativeChannel : webInfo.channel);
  const isPreview = channel === "preview" || Boolean(version?.endsWith("preview"));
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
      set(errorMessage(e.message));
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
    if ((!native && !browserBackend()) || !me || product !== "traveler") return;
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
  const renderAppearance = (labeled: boolean) => {
    const toneControl = (
      <Select
        aria-label="外观主题"
        value={toneChoice}
        onChange={(e) => {
          const next = e.target.value as ToneChoice;
          setToneChoice(next);
          if (next === "system") {
            clear?.("ddh.tone");
            setSystemNight(
              typeof matchMedia === "function"
                ? matchMedia("(prefers-color-scheme: dark)").matches
                : false,
            );
          } else {
            save("ddh.tone", next);
          }
        }}
      >
        <option value="system">跟随系统</option>
        <option value="day">云海酒店（浅色）</option>
        <option value="night">星轨夜车（深色）</option>
      </Select>
    );
    const motionControl = (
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
    );
    return (
      <div className="stack">
        {unsaved && <output>未能保存本机偏好，下次打开时可能需要重新选择。</output>}
        <div className="row">
          {labeled ? <Field label="外观主题">{toneControl}</Field> : toneControl}
          {labeled ? <Field label="背景动效">{motionControl}</Field> : motionControl}
        </div>
        {osReducedMotion && motion === "play" && (
          <small>系统已开启「减少动态效果」，动态场景当前已自动停用。</small>
        )}
      </div>
    );
  };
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
  const renderShell = (launcher?: Launcher, paneWidth?: number) => {
    const effectiveWidth = paneWidth ?? width;
    const forcedCompact = layout !== "phone" && (effectiveWidth <= 720 || width < 760);
    const small = forcedCompact ? !railOpen : mini;
    const brand = isPreview ? `${title} Preview` : title;
    const railAction = small ? "展开侧栏" : "收起侧栏";
    return (
      <div className={`shell ${small ? "mini" : ""}`} data-compact={forcedCompact}>
        <nav
          aria-label="主导航"
          className="rail"
          onBlur={(e) => {
            if (
              forcedCompact &&
              railOpen &&
              !e.currentTarget.contains(e.relatedTarget as Node | null)
            ) {
              expandRail(false);
            }
          }}
          onKeyDown={(e) => {
            if (forcedCompact && railOpen && e.key === "Escape") {
              e.preventDefault();
              expandRail(false);
              e.currentTarget.querySelector<HTMLButtonElement>(".mark")?.focus();
            }
          }}
        >
          <button
            className="mark"
            type="button"
            aria-label={`${brand}，${railAction}`}
            title={`${brand}，${railAction}`}
            aria-expanded={!small}
            onClick={() => {
              if (forcedCompact) expandRail(!railOpen);
              else shrink(!mini);
            }}
          >
            <img src={logo} alt="" />
            <span className="markLabel">
              <span>{title}</span>
              {isPreview && <span className="previewBadge">Preview</span>}
            </span>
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
                expandRail(false);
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
          {product === "traveler" && me && !offline && (
            <DeviceNotices key={me.context ?? me.id} account={me} />
          )}
          {msg && <p role="alert">{msg}</p>}
          <Suspense fallback={<Spinner label="正在加载页面" />}>
            {page === button.length - 1 && me ? (
              <SettingsView
                phone={layout === "phone"}
                prepared={prepared}
                run={run}
                account={me}
                appearance={renderAppearance(true)}
                logout={() =>
                  run(async () => {
                    await post("logout");
                    accountSignedOut();
                    setWebInfo({ loaded: false });
                    go(0);
                    identify(null);
                  })
                }
              />
            ) : product === "admin" && me && "setupOnly" in me && me.setupOnly === true ? (
              <section className="stack">
                {LegalEditor && <LegalEditor setupOnly />}
                <Button
                  onClick={() =>
                    run(async () => {
                      await post("logout");
                      accountSignedOut();
                      setWebInfo({ loaded: false });
                      go(0);
                      identify(null);
                    })
                  }
                >
                  退出登录
                </Button>
              </section>
            ) : product === "studio" && me && StudioView ? (
              <StudioView me={me} page={page} run={run} />
            ) : product === "admin" && me && AdminView ? (
              <AdminView key={me.id} run={run} account={me} />
            ) : me && launcher && TravelerDreams ? (
              <TravelerDreams
                key={offline ? "offline" : "connected"}
                launcher={launcher}
                account={me}
                onAccount={identify}
                run={run}
                lobby={page === 1}
                visit={(query) => {
                  lobbySearch.current = query;
                  go(1);
                }}
                lobbySearch={lobbySearch}
              />
            ) : null}
          </Suspense>
        </main>
      </div>
    );
  };
  return (
    <FluentProvider
      theme={night ? darkTheme : lightTheme}
      data-ddh=""
      data-tone={night ? "night" : "day"}
      data-type={sim?.get("density") || (touch ? "touch" : "compact")}
      data-layout={layout}
      className="sky"
    >
      {!me ? (
        <main className="arrival" data-onboarding={!seen}>
          <Background night={night} motion={!seen ? "pause" : motion} />
          <div className="entry">
            <div className="brand">
              <img src={logo} alt="星轨云鲸" />
              <span>{title}</span>
              {isPreview && <span className="previewBadge">Preview</span>}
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
              <Suspense fallback={<Spinner label="正在加载连接面板" />}>
                <NativeEntry onChange={identify} onChannel={setNativeChannel} />
              </Suspense>
            ) : (
              <>
                <Auth onChange={identify} onInfo={setWebInfo} />
                <Accounts hasAccounts={webInfo.hasAccounts} infoLoaded={webInfo.loaded} />
              </>
            )}
            {seen && product === "admin" && native && TransferPanel && (
              <Suspense fallback={null}>
                <TransferPanel offline />
              </Suspense>
            )}
            {seen && renderAppearance(false)}
          </div>
        </main>
      ) : product === "traveler" && TravelerWorkspace ? (
        <Suspense fallback={<Spinner label="正在准备旅者空间" />}>
          <TravelerWorkspace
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
            {(launcher, paneWidth) => renderShell(launcher, paneWidth)}
          </TravelerWorkspace>
        </Suspense>
      ) : (
        <div className="desk">
          <div className="hotelPane" data-width="auto">
            {renderShell()}
          </div>
        </div>
      )}
    </FluentProvider>
  );
}
