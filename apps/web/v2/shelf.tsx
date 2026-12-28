import { Button, Checkbox, SearchBox, Tab, TabList } from "@fluentui/react-components";
import {
  ArrowClockwiseRegular,
  ArrowDownRegular,
  ArrowDownloadRegular,
  ArrowLeftRegular,
  ArrowRightRegular,
  ArrowSortRegular,
  ArrowUpRegular,
  CheckmarkRegular,
  ChevronLeftRegular,
  ChevronRightRegular,
  GridRegular,
  ReOrderDotsVerticalRegular,
  StarFilled,
  StarRegular,
  WarningRegular,
} from "@fluentui/react-icons";
import {
  type PointerEvent,
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { type Account, client } from "../../../platform/sdk/src/client";
import type { Environment } from "../../../platform/sdk/src/index";
import { useHotelBack } from "./HotelBack";
import { type Dream, Icon, Landscape, motif } from "./ShelfArtwork";
import { assess } from "./ShelfCompatibility";
import { Details, dayText } from "./ShelfDetails";
import { native, rpc } from "./connection";
import { environment } from "./environment";
import { type Launcher, canSave, saveShortcut } from "./launch";
import "./shelf.css";

const api = client(rpc);
type Props = {
  launcher: Launcher;
  account: Account;
  onAccount: (a: Account) => void;
  run: (f: () => Promise<unknown>) => void;
  lobby: boolean;
  visit: (query?: string) => void;
  lobbySearch?: { current: string | undefined };
};
const rankings = ["使用榜", "在线榜", "评分榜"];
const pageSize = 24;
type View = {
  type: "main" | "directory" | "category" | "detail" | "chart";
  query: string;
  only: boolean;
  rank: string;
  index: number;
  limit: number;
  category?: string;
  group?: string;
  id?: string;
};
type Place = { view: View; top: number; focus: string };
const first: View = {
  type: "main",
  query: "",
  only: false,
  rank: "使用榜",
  index: 0,
  limit: pageSize,
};
function score(x: Dream, key: string) {
  return key === "使用榜" ? x.uses : key === "在线榜" ? x.online : (x.rating ?? 0);
}
function value(x: Dream, key: string) {
  if (key === "使用榜") return `${x.uses.toLocaleString("zh-CN")} 人使用`;
  if (key === "在线榜") return `${x.online.toLocaleString("zh-CN")} 人在线`;
  return x.rating ? `${x.rating} 分` : "暂无评分";
}
function recent(a: Dream, b: Dream) {
  return (
    (Date.parse(b.published) || 0) - (Date.parse(a.published) || 0) || a.id.localeCompare(b.id)
  );
}
const normalize = (v: string) => v.normalize("NFKC").trim().toLocaleLowerCase();
const keyOf = (type: string, id: string) => `${type}/${id}`;
function jump(container: HTMLElement, key: string, scroll = false) {
  const controls = container.querySelectorAll<HTMLElement>("[data-shelf-key]");
  const target = Array.from(controls).find(
    (e) => e.dataset.shelfKey === key && !e.hasAttribute("disabled"),
  );
  const item = target ?? container.querySelector<HTMLElement>(".shelfAction, .shelfTop input");
  item?.focus({ preventScroll: true });
  if (scroll) item?.scrollIntoView({ block: "nearest" });
}

export function Dreams({ launcher, account, onAccount, run, lobby, visit, lobbySearch }: Props) {
  const [items, set] = useState<Dream[]>([]);
  const [view, go] = useState<View>(first);
  // A handoff lasts only until the newly mounted lobby consumes it.
  const followLink = useRef(true);
  useLayoutEffect(() => {
    if (!lobby || !lobbySearch) return;
    const term = lobbySearch.current;
    lobbySearch.current = undefined;
    if (term && !account.disconnected) {
      followLink.current = false;
      go({ ...first, query: term });
    }
  }, [lobby, lobbySearch, account.disconnected]);
  const [read, mark] = useState<"loading" | "ready" | "error">("loading");
  const [notice, tell] = useState("");
  const [saving, wait] = useState(false);
  const [organize, edit] = useState(false);
  const [env, measure] = useState<Environment>();
  const [target, highlight] = useState("");
  const root = useRef<HTMLDivElement>(null);
  const live = useRef(false);
  const writing = useRef(false);
  const request = useRef(0);
  const drag = useRef<{ id: string; pointer: number; over: string } | undefined>(undefined);
  const trail = useRef<Place[]>([]);
  const nextFocus = useRef<{ top: number; focus: string } | undefined>(undefined);
  const tabs = useId();
  const ids = account.favorites;
  const offline = !!account.disconnected;
  const detail = view.type === "detail";
  const directory = view.type === "directory";
  const chart = view.type === "chart";
  const back = view.type !== "main";
  const main = lobby && !back;
  const query = normalize(view.query);
  const favorites = useMemo(() => new Set(ids), [ids]);
  const all = useMemo(() => new Map(items.map((x) => [x.id, x])), [items]);
  const current = view.id ? all.get(view.id) : undefined;

  const refresh = useCallback(async (initial = false) => {
    const seq = ++request.current;
    if (initial) mark("loading");
    try {
      const result = await api.catalog();
      if (!live.current || seq !== request.current) return;
      set(result.slice().sort(recent));
      mark("ready");
      if (initial && followLink.current) {
        followLink.current = false;
        const path = new URLSearchParams(location.search).get("dream");
        if (path) go({ ...first, type: "detail", id: path });
      }
    } catch (e) {
      if (live.current && seq === request.current) {
        if (initial) mark("error");
        throw e;
      }
    }
  }, []);
  useEffect(() => {
    live.current = true;
    run(() => refresh(true));
    return () => {
      live.current = false;
      request.current++;
    };
  }, [run, refresh]);

  useLayoutEffect(() => {
    const pane = root.current?.closest<HTMLElement>(".desk");
    if (!pane) return;
    const host = environment(pane);
    return host.listen(({ effectiveEnvironment }) => measure(effectiveEnvironment));
  }, []);
  // The surrounding portal owns scrolling. Save each level separately, including
  // the exact source card (a dream can also occur on a chart and in the new list).
  function forward(type: View["type"], focus: string, fields: Partial<View> = {}) {
    const content = root.current?.closest("main");
    trail.current.push({ view, top: content?.scrollTop ?? 0, focus });
    nextFocus.current = { top: 0, focus: type === "detail" ? "nav" : "search" };
    tell("");
    go({ ...first, rank: view.rank, only: view.only, type, ...fields });
  }
  useHotelBack("shelf", back ? returnToList : undefined);
  function returnToList() {
    const last = trail.current.pop();
    nextFocus.current = last ?? { top: 0, focus: "search" };
    tell("");
    go(last?.view ?? first);
  }
  useLayoutEffect(() => {
    const node = root.current;
    const position = nextFocus.current;
    if (!node || !position) return;
    nextFocus.current = undefined;
    const main = node.closest("main");
    if (main) main.scrollTop = position.top;
    if (position.focus === "search") {
      // Keep the directory/back command under the pointer on touchscreens.
      jump(node, "nav");
    } else jump(node, position.focus);
  });
  function patch(state: Partial<View>) {
    go((v) => ({ ...v, ...state }));
    tell("");
  }
  function updateQuery(q: string) {
    patch({ query: q, index: 0, limit: pageSize });
  }
  const fits = useMemo(
    () => new Map(items.map((item) => [item.id, env ? assess(item, env) : {}])),
    [items, env],
  );
  const match = (v: string) => normalize(v).includes(query);
  const eligible = items.filter((x) => !view.only || !fits.get(x.id)?.blocked);
  const visible = eligible.filter(
    (x) =>
      (!view.category ||
        (x.category === view.category && (x.group?.trim() || "") === view.group)) &&
      match(`${x.title} ${x.summary} ${x.category}`),
  );
  const pinned = ids.flatMap((id) => {
    const x = all.get(id);
    return x && match(`${x.title} ${x.summary} ${x.category}`) ? [x] : [];
  });
  const mineItems = offline ? [...pinned, ...visible.filter((x) => !favorites.has(x.id))] : pinned;
  const ranked = visible
    .filter((x) => score(x, view.rank) > 0)
    .sort((a, b) => score(b, view.rank) - score(a, view.rank) || recent(a, b));
  const curated = visible.filter((v) => v.recommended);
  const groups = new Map<string, Map<string, { entry: Dream; count: number }>>();
  if (directory) {
    for (const item of eligible) {
      const group = item.group?.trim() || "";
      if (!match(item.category) && !match(group)) continue;
      let types = groups.get(group);
      if (!types) {
        types = new Map();
        groups.set(group, types);
      }
      const current = types.get(item.category);
      if (current) current.count++;
      else types.set(item.category, { entry: item, count: 1 });
    }
  }
  const categories = Array.from(groups).sort(([a], [b]) => a.localeCompare(b, "zh-CN"));
  const count = categories.reduce((n, [, types]) => n + types.size, 0);
  async function syncOrder() {
    const fresh = await api.account();
    if (live.current && fresh.id === account.id && fresh.instance === account.instance) {
      if (!fresh.favorites.length) edit(false);
      onAccount(fresh);
    }
  }
  function save(next: string[], text: string, focus?: string) {
    if (offline || writing.current) return;
    writing.current = true;
    wait(true);
    tell("正在保存收藏…");
    run(async () => {
      try {
        const response = await api.favorites(next, account.revision);
        if (!live.current) return;
        if (!next.length) edit(false);
        onAccount({ ...account, ...response, favorites: next });
        tell(text);
        if (focus)
          requestAnimationFrame(() => {
            if (root.current) jump(root.current, focus, true);
          });
      } catch (err) {
        if (!live.current) return;
        try {
          await syncOrder();
          if (live.current) tell("已重新读取收藏，请核对最新顺序。");
        } catch (failure) {
          if (live.current) tell("收藏保存结果尚未确认，请重新打开我的美梦。");
          throw failure;
        }
        if (!(err instanceof Error) || err.message !== "WRITE_CONFLICT") throw err;
      } finally {
        writing.current = false;
        if (live.current) wait(false);
      }
    });
  }
  function move(id: string, over: string) {
    if (!organize || query || saving || offline || id === over) return;
    const after = ids.indexOf(over);
    const from = ids.indexOf(id);
    if (from < 0 || after < 0) return;
    const next = ids.slice();
    next.splice(from, 1);
    next.splice(after, 0, id);
    save(next, `已将「${all.get(id)?.title}」移到第 ${after + 1} 位。`, keyOf("move", id));
  }
  function star(x: Dream, button = false) {
    if (offline) return null;
    const selected = favorites.has(x.id);
    const verb = selected ? "取消收藏" : "收藏";
    return (
      <Button
        className="shelfStar"
        data-favorite={selected}
        appearance={button ? "secondary" : "subtle"}
        aria-label={verb + x.title}
        title={verb}
        icon={selected ? <StarFilled /> : <StarRegular />}
        disabled={saving}
        onClick={() =>
          save(
            selected ? ids.filter((i) => i !== x.id) : [...ids, x.id],
            selected ? `已取消收藏「${x.title}」。` : `已将「${x.title}」加入我的美梦。`,
          )
        }
      >
        {button ? verb : undefined}
      </Button>
    );
  }
  function shortcut(x: Dream, compact = false) {
    if (!canSave()) return compact ? null : <small>当前环境暂不支持创建系统快捷方式。</small>;
    return (
      <Button
        icon={<ArrowDownloadRegular />}
        appearance={compact ? "subtle" : "secondary"}
        aria-label={`创建快捷方式 ${x.title}`}
        title={native ? "在桌面创建快捷方式" : "下载 Windows 网址快捷方式"}
        onClick={() =>
          run(async () => {
            const msg = await saveShortcut(x, account);
            if (live.current) tell(msg);
          })
        }
      >
        {compact ? undefined : "创建快捷方式"}
      </Button>
    );
  }
  function condition(x: Dream) {
    const state = fits.get(x.id);
    if (state?.blocked)
      return (
        <span className="shelfWarning">
          <WarningRegular aria-hidden="true" />
          {state.blocked}
        </span>
      );
    if (state?.hint) return <span className="shelfHint">{state.hint}</span>;
    return null;
  }
  function openDetails(x: Dream, source: string) {
    return {
      "data-shelf-key": keyOf(source, x.id),
      onClick: () => forward("detail", keyOf(source, x.id), { id: x.id }),
    };
  }
  function card(x: Dream, index: number, source: "listing" | "rank" | "new") {
    return (
      <div key={x.id} className="dream shelfCard">
        <button type="button" {...openDetails(x, source)}>
          <span className="shelfStamp">
            <Icon item={x} />
            {source === "rank" && (
              <span className="shelfNumber" data-rank={index + 1}>
                {index + 1}
              </span>
            )}
          </span>
          <span className="shelfText">
            <strong dir="auto">{x.title}</strong>
            <span className="shelfSummary" dir="auto">
              {x.summary}
            </span>
            <span className="shelfMeta">
              {source === "rank"
                ? value(x, view.rank)
                : source === "new" && dayText(x.published)
                  ? `${dayText(x.published)} 上架`
                  : `${x.category} · ${value(x, "评分榜")}`}
            </span>
            {condition(x)}
          </span>
        </button>
        {star(x)}
      </div>
    );
  }
  function feature(x: Dream, coast = false) {
    return (
      <div className="dream shelfFeature" key={x.id} data-symbol={motif(x.title + x.category)}>
        <button type="button" {...openDetails(x, "featured")}>
          <Landscape coast={coast} />
          <span className="shelfLead">
            <span className="shelfHeroTitle">
              <Icon item={x} />
              <strong dir="auto">{x.title}</strong>
            </span>
            <span className="shelfSummary" dir="auto">
              {x.summary}
            </span>
            {condition(x)}
            <span className="shelfLink">
              查看详情 <ArrowRightRegular aria-hidden="true" />
            </span>
          </span>
        </button>
        {star(x)}
      </div>
    );
  }
  function over(e: PointerEvent<HTMLButtonElement>) {
    const picked = drag.current;
    if (!picked || picked.pointer !== e.pointerId) return;
    const node = document
      .elementFromPoint(e.clientX, e.clientY)
      ?.closest<HTMLElement>("[data-place]");
    picked.over = node?.dataset.place ?? "";
    highlight(picked.over);
  }
  function drop(e: PointerEvent<HTMLButtonElement>) {
    const picked = drag.current;
    if (!picked || picked.pointer !== e.pointerId) return;
    over(e);
    drag.current = undefined;
    highlight("");
    move(picked.id, picked.over);
  }
  function home(x: Dream) {
    const i = pinned.indexOf(x);
    const shift = (by: number) => move(x.id, pinned[i + by]?.id ?? "");
    return (
      <div key={x.id} data-place={x.id} data-target={x.id === target} className="dream shelfSaved">
        <button type="button" {...openDetails(x, "saved")}>
          <Icon item={x} />
          <strong dir="auto">{x.title}</strong>
          {condition(x)}
          <span className="shelfHint">查看详情</span>
        </button>
        {organize && (
          <div className="shelfMove">
            <Button
              appearance="subtle"
              icon={<ArrowUpRegular />}
              aria-label={`前移${x.title}`}
              disabled={saving || i === 0}
              onClick={() => shift(-1)}
            />
            <Button
              appearance="subtle"
              icon={<ArrowDownRegular />}
              aria-label={`后移${x.title}`}
              disabled={saving || i === pinned.length - 1}
              onClick={() => shift(1)}
            />
            <Button
              appearance="subtle"
              className="shelfDrag"
              icon={<ReOrderDotsVerticalRegular />}
              data-shelf-key={keyOf("move", x.id)}
              disabled={saving}
              aria-label={`移动${x.title}`}
              title="拖动排序，或按方向键移动"
              onPointerDown={(e) => {
                if (!e.isPrimary || e.button !== 0 || saving) return;
                e.currentTarget.setPointerCapture(e.pointerId);
                drag.current = { id: x.id, over: x.id, pointer: e.pointerId };
              }}
              onPointerMove={over}
              onPointerUp={drop}
              onLostPointerCapture={() => {
                drag.current = undefined;
                highlight("");
              }}
              onKeyDown={(e) => {
                if (!["ArrowLeft", "ArrowUp", "ArrowDown", "ArrowRight"].includes(e.key)) return;
                e.preventDefault();
                shift(e.key === "ArrowUp" || e.key === "ArrowLeft" ? -1 : 1);
              }}
              onClick={(e) => {
                if (!e.detail) tell("按方向键移动，或使用前移和后移按钮。");
              }}
            />
            {shortcut(x, true)}
            {star(x)}
          </div>
        )}
      </div>
    );
  }

  function grid(list: Dream[], source: "listing" | "rank" | "new") {
    return (
      <>
        <div className="shelfGrid">
          {list.slice(0, view.limit).map((x, i) => card(x, i, source))}
        </div>
        {list.length > view.limit && (
          <Button appearance="subtle" onClick={() => patch({ limit: view.limit + pageSize })}>
            显示更多（还有 {list.length - view.limit} 个）
          </Button>
        )}
      </>
    );
  }
  function noResults() {
    return (
      <div className="shelfEmpty">
        <div className="shelfHeading">
          <h2 aria-live="polite">
            {offline
              ? "已下载的梦境中没有匹配项"
              : !lobby
                ? "收藏中没有找到这个梦境"
                : view.category
                  ? `「${view.category}」中没有符合条件的梦境`
                  : "大厅中没有符合条件的梦境"}
          </h2>
          {lobby && filterOnly}
        </div>
        {!lobby && !offline && query && (
          <Button appearance="primary" onClick={() => visit(view.query)}>
            在大厅搜索
          </Button>
        )}
        {(query || view.only) && (
          <Button onClick={() => patch({ only: false, query: "", limit: pageSize })}>
            清除筛选
          </Button>
        )}
      </div>
    );
  }
  function mine() {
    if (!mineItems.length) {
      if (query) return noResults();
      return (
        <section className="shelfEmpty shelfWelcome">
          <Landscape />
          <h2>{offline ? "这里没有可离线使用的梦境" : "这里等着你的第一个美梦"}</h2>
          <p>
            {offline
              ? "连接酒店，下载支持离线使用的梦境。"
              : "在梦境大厅点亮星标，最先收藏的三个梦境会坐在前排。"}
          </p>
          {!offline && (
            <Button
              appearance="primary"
              iconPosition="after"
              icon={<ArrowRightRegular />}
              onClick={() => visit()}
            >
              去梦境大厅
            </Button>
          )}
        </section>
      );
    }
    return (
      <section className="shelfSection">
        <div className="shelfHeading">
          <h2>
            {offline ? "已下载的梦境" : query ? "收藏搜索结果" : "收藏的梦境"}{" "}
            <span className="shelfCount">{mineItems.length}</span>
          </h2>
          {organize && <small>拖动手柄，或使用方向键移动</small>}
        </div>
        <div className="shelfSavedGrid shelfFront" data-reorder={organize}>
          {mineItems.slice(0, 3).map(home)}
        </div>
        {mineItems.length > 3 && (
          <>
            <h2 className="shelfMore">{offline || query ? "更多梦境" : "其他收藏"}</h2>
            <div className="shelfSavedGrid" data-reorder={organize}>
              {mineItems.slice(3).map(home)}
            </div>
          </>
        )}
      </section>
    );
  }
  function directoryPage() {
    return (
      <section className="shelfSection">
        <div className="shelfHeading">
          <h2>
            类型目录 <span className="shelfCount">{count} 个类型</span>
          </h2>
          {filterOnly}
        </div>
        {categories.map(([group, types]) => (
          <div className="shelfTypes" key={group}>
            {(group || categories.length > 1) && <h3 dir="auto">{group || "其他类型"}</h3>}
            <div className="shelfTypeGrid">
              {Array.from(types)
                .sort(([a], [b]) => a.localeCompare(b, "zh-CN"))
                .map(([name, { entry, count }]) => {
                  const key = keyOf(group, name);
                  return (
                    <button
                      key={name}
                      type="button"
                      data-shelf-key={key}
                      onClick={() => forward("category", key, { category: name, group })}
                    >
                      <Icon item={{ ...entry, title: name, icon: undefined }} />
                      <span>
                        <strong dir="auto">{name}</strong>
                        <small>{count} 个梦境</small>
                      </span>
                      <ChevronRightRegular aria-hidden="true" />
                    </button>
                  );
                })}
            </div>
          </div>
        ))}
        {!count && (
          <div className="shelfEmpty">
            <p aria-live="polite">{query ? "没有匹配的类型或分组。" : "暂无可选类型。"}</p>
            {(query || view.only) && (
              <Button onClick={() => patch({ query: "", only: false })}>清除筛选</Button>
            )}
          </div>
        )}
      </section>
    );
  }
  function charts() {
    return (
      <section className="shelfSection">
        {chart && (
          <div className="shelfHeading">
            <h2>完整榜单</h2>
            {filterOnly}
          </div>
        )}
        <div className="shelfTabs">
          <TabList
            aria-label="梦境榜单"
            selectedValue={view.rank}
            selectTabOnFocus
            onTabSelect={(_, v) => patch({ rank: String(v.value), limit: pageSize })}
          >
            {rankings.map((name, i) => (
              <Tab
                id={`${tabs}-tab-${i}`}
                aria-controls={`${tabs}-panel-${i}`}
                key={name}
                value={name}
              >
                {name}
              </Tab>
            ))}
          </TabList>
          {!chart && (
            <Button
              appearance="subtle"
              data-shelf-key="chart"
              icon={<ChevronRightRegular />}
              iconPosition="after"
              onClick={() => forward("chart", "chart")}
            >
              完整榜单
            </Button>
          )}
        </div>
        {rankings.map((name, i) => (
          <div
            key={name}
            role="tabpanel"
            id={`${tabs}-panel-${i}`}
            aria-labelledby={`${tabs}-tab-${i}`}
            hidden={view.rank !== name}
          >
            {name === view.rank &&
              (ranked.length ? (
                grid(chart ? ranked : ranked.slice(0, 3), "rank")
              ) : (
                <p>
                  {name === "在线榜"
                    ? "最近 90 秒暂无在线旅者。"
                    : name === "使用榜"
                      ? "还没有使用记录。"
                      : "还没有旅者评分。"}
                </p>
              ))}
          </div>
        ))}
        {chart && (
          <details className="shelfInfo">
            <summary>榜单说明</summary>
            <p>
              使用榜按历来使用过梦境的旅者数排序。在线榜统计最近 90
              秒内活跃的旅者。两榜均按账号去重。评分榜使用每位旅者的最新评分计算平均分，保留一位小数。
            </p>
            <p>
              相同数值按最近上架优先，再按梦境编号排序。上架日期使用协调世界时（UTC）。榜单依据本次读取的大厅数据生成。
            </p>
          </details>
        )}
      </section>
    );
  }
  const filterOnly = !offline && (
    <div className="shelfOnly">
      <Checkbox
        label="仅看可用"
        checked={view.only}
        onChange={(_, v) => patch({ only: v.checked === true, index: 0, limit: pageSize })}
      />
    </div>
  );
  function hall() {
    if (!items.length)
      return (
        <div className="shelfEmpty stack">
          <h2>还没有上架的梦境</h2>
          <p>管理员在造梦空间或酒店后台上架梦境后，这里会自动展示。</p>
          <div>
            <Button appearance="outline" onClick={() => run(() => refresh(true))}>
              刷新大厅
            </Button>
          </div>
        </div>
      );
    if (!visible.length) return noResults();
    if (chart) return charts();
    if (offline || query || view.category) {
      return (
        <section className="shelfSection">
          <div className="shelfHeading">
            <h2>
              {view.category ?? (offline ? "已下载的梦境" : "大厅搜索结果")}{" "}
              <span className="shelfCount">{visible.length}</span>
            </h2>
            {filterOnly}
          </div>
          {grid(visible, "listing")}
        </section>
      );
    }
    const selected = view.index % (curated.length || 1);
    const cycle = (n: number) => patch({ index: (selected + n + curated.length) % curated.length });
    return (
      <>
        <section className="shelfSection">
          <div className="shelfHeading">
            <h2>精选梦境</h2>
            {filterOnly}
            {curated.length > 1 && (
              <div className="shelfPages">
                <Button
                  icon={<ChevronLeftRegular />}
                  aria-label="上一项精选"
                  onClick={() => cycle(-1)}
                />
                <Button
                  icon={<ChevronRightRegular />}
                  aria-label="下一项精选"
                  onClick={() => cycle(1)}
                />
              </div>
            )}
          </div>
          {curated.length ? (
            <div className="shelfFeatures" aria-live="polite">
              {feature(curated[selected]!)}
              {curated.length > 1 && feature(curated[(selected + 1) % curated.length]!, true)}
            </div>
          ) : (
            <p>酒店还没有推荐梦境。</p>
          )}
        </section>
        {charts()}
        <section className="shelfSection">
          <div className="shelfHeading">
            <h2>新梦境</h2>
            <small>最新上架优先</small>
          </div>
          {grid(visible, "new")}
        </section>
      </>
    );
  }
  const placeholder = directory
    ? "搜索类型或分组"
    : offline
      ? "在已下载的梦境中搜索"
      : view.category
        ? `在「${view.category}」中搜索`
        : lobby
          ? "在大厅中搜索"
          : "在收藏中搜索";
  return (
    <div className="dreamShelf" ref={root} data-page={view.type}>
      <div className="shelfTop">
        {!detail && (
          <SearchBox
            value={view.query}
            appearance="filled-lighter"
            onChange={(_, v) => updateQuery(v.value)}
            placeholder={placeholder}
            disabled={organize}
            dismiss={{ title: "清除搜索", "aria-label": "清除搜索" }}
            aria-label={placeholder}
          />
        )}
        {back || main ? (
          <Button
            className="shelfAction"
            data-shelf-key="nav"
            icon={back ? <ArrowLeftRegular /> : <GridRegular />}
            onClick={() => (back ? returnToList() : forward("directory", "nav"))}
          >
            {back ? "返回" : "类型目录"}
          </Button>
        ) : (
          !offline &&
          !!ids.length && (
            <Button
              className="shelfAction"
              data-shelf-key="nav"
              icon={organize ? <CheckmarkRegular /> : <ArrowSortRegular />}
              onClick={() => {
                edit(!organize);
                updateQuery("");
              }}
            >
              {organize ? "完成" : "整理"}
            </Button>
          )
        )}
      </div>
      <output className="shelfNotice">{notice}</output>
      {read === "loading" ? (
        <output>正在读取梦境…</output>
      ) : read === "error" ? (
        <div className="shelfEmpty">
          <h2>暂时无法读取梦境</h2>
          <Button icon={<ArrowClockwiseRegular />} onClick={() => run(() => refresh(true))}>
            重新读取
          </Button>
        </div>
      ) : detail ? (
        current ? (
          <Details
            item={current}
            key={current.id}
            offline={offline}
            launcher={launcher}
            run={run}
            actions={
              <>
                {star(current, true)}
                {shortcut(current)}
              </>
            }
            blocked={fits.get(current.id)?.blocked}
            hint={fits.get(current.id)?.hint}
            refresh={refresh}
          />
        ) : (
          <div className="shelfEmpty">
            <h2>找不到这个梦境</h2>
            <p>它可能已下架，或当前酒店未开放。</p>
          </div>
        )
      ) : !lobby ? (
        mine()
      ) : directory ? (
        directoryPage()
      ) : (
        hall()
      )}
    </div>
  );
}
