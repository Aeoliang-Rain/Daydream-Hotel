import { Button, Field, Input, Select, Tab, TabList, Textarea } from "@fluentui/react-components";
import {
  ArrowDownRegular,
  ArrowDownloadRegular,
  ArrowLeftRegular,
  ArrowRightRegular,
  ArrowUpRegular,
  BookOpenRegular,
  CopyRegular,
  GridRegular,
  SearchRegular,
  StarFilled,
  StarRegular,
} from "@fluentui/react-icons";
import { useEffect, useState } from "react";
import { type Account, type Listing, client } from "../../../platform/sdk/src/client";
import { rpc, windowsClient } from "./connection";
import { type Launcher, canSave, saveShortcut } from "./launch";
import { Permission, supported } from "./runtime";
const api = client(rpc);
type Props = {
  launcher: Launcher;
  account: Account;
  onAccount: (a: Account) => void;
  run: (f: () => Promise<unknown>) => void;
  lobby: boolean;
  visit: () => void;
};
export function Dreams({ launcher, account, onAccount, run, lobby, visit }: Props) {
  const [items, set] = useState<Listing[]>([]);
  const [filter, search] = useState("");
  const [cat, choose] = useState("");
  const [dir, toggle] = useState(false);
  const [rank, sort] = useState("使用榜");
  const [full, list] = useState<Listing | null>(null);
  const [reviews, comments] = useState<{ score: number; text: string }[]>([]);
  const [notice, tell] = useState("");
  const [busy, load] = useState(true);
  const ids = account.favorites;
  useEffect(() => {
    run(async () => {
      try {
        const apps = await api.catalog();
        set(apps);
        const path = new URLSearchParams(location.search).get("dream");
        if (path) list(apps.find((x) => x.id === path) ?? null);
      } finally {
        load(false);
      }
    });
  }, [run]);
  useEffect(() => {
    if (!full) return;
    let live = true;
    comments([]);
    run(async () => {
      const v = await api.reviews(full.id);
      if (live) comments(v);
    });
    return () => {
      live = false;
    };
  }, [full, run]);
  const match = (v: string) => v.toLocaleLowerCase().includes(filter.trim().toLocaleLowerCase());
  const visible = items.filter(
    (x) => match(`${x.title} ${x.summary}`) && (!cat || x.category === cat),
  );
  const pinned = ids
    .map((id) => visible.find((x) => x.id === id))
    .filter((x): x is Listing => Boolean(x));
  const save = (next: string[]) =>
    run(async () => {
      const response = await api.favorites(next, account.revision);
      onAccount({ ...account, ...response, favorites: next });
    });
  function move(id: string, offset: number) {
    const next = ids.slice();
    const i = ids.indexOf(id);
    next.splice(i, 1);
    next.splice(i + offset, 0, id);
    save(next);
  }
  function star(x: Listing) {
    if (account.disconnected) return null;
    const selected = ids.includes(x.id);
    return (
      <Button
        appearance="subtle"
        aria-pressed={selected}
        aria-label={(selected ? "取消收藏" : "收藏") + x.title}
        icon={selected ? <StarFilled /> : <StarRegular />}
        onClick={() => save(selected ? ids.filter((y) => y !== x.id) : [...ids, x.id])}
      />
    );
  }
  function shortcut(x: Listing, compact = false) {
    if (!canSave()) return compact ? null : <p>当前环境暂不支持创建系统快捷方式。</p>;
    return (
      <Button
        icon={<ArrowDownloadRegular />}
        appearance={compact ? "subtle" : "secondary"}
        aria-label={`创建快捷方式 ${x.title}`}
        title={windowsClient ? "在桌面创建快捷方式" : "下载 Windows 网址快捷方式"}
        onClick={() =>
          run(async () => {
            tell(await saveShortcut(x, account));
          })
        }
      >
        {compact ? undefined : "创建快捷方式"}
      </Button>
    );
  }
  function card(x: Listing) {
    const i = ids.indexOf(x.id);
    return (
      <div key={x.id} className="dream">
        <button type="button" onClick={() => list(x)}>
          <span className="tile">
            <BookOpenRegular />
          </span>
          <span>
            <strong>{x.title}</strong>
            <small>{x.summary}</small>
            {!supported(x) && <small>当前设备暂不支持打开</small>}
            {lobby && rank === "在线榜" && x.online > 0 && <small>{x.online} 人在线</small>}
            <small>
              {x.category} · {x.rating ? `${x.rating} 分` : "暂无评分"}
            </small>
          </span>
        </button>
        {star(x)}
        {!lobby && !account.disconnected && (
          <div className="row">
            {shortcut(x, true)}
            <Button
              icon={<ArrowUpRegular />}
              appearance="subtle"
              aria-label={`前移${x.title}`}
              disabled={i === 0}
              onClick={() => move(x.id, -1)}
            />
            <Button
              icon={<ArrowDownRegular />}
              appearance="subtle"
              aria-label={`后移${x.title}`}
              disabled={i === ids.length - 1}
              onClick={() => move(x.id, 1)}
            />
          </div>
        )}
      </div>
    );
  }
  const categories = Array.from(new Set(items.map((x) => x.category))).sort();
  const ranked =
    rank === "在线榜"
      ? visible.filter((x) => x.online > 0).sort((a, b) => b.online - a.online)
      : visible
          .filter((x) => (rank === "使用榜" ? x.uses : x.rating))
          .sort((a, b) =>
            rank === "使用榜" ? b.uses - a.uses : Number(b.rating) - Number(a.rating),
          );
  if (full)
    return (
      <div className="stack">
        <div className="row">
          <Button icon={<ArrowLeftRegular />} onClick={() => list(null)}>
            返回
          </Button>
          <h2>{full.title}</h2>
          {star(full)}
        </div>
        <p>{full.summary}</p>
        <p>
          {full.category} · {full.version}
        </p>
        <Button
          icon={<CopyRegular />}
          onClick={() =>
            run(async () => {
              const url = new URL(location.origin + location.pathname);
              url.searchParams.set("dream", full.id);
              await navigator.clipboard.writeText(url.href);
              tell("已复制梦境详情链接");
            })
          }
        >
          复制梦境链接
        </Button>
        <output>{notice}</output>
        {shortcut(full)}
        <Permission entry={full} launcher={launcher} run={run} />
        {!account.disconnected && (
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              const data = new FormData(e.currentTarget);
              run(async () => {
                await api.review(full.id, String(data.get("text")), Number(data.get("score")));
                comments(await api.reviews(full.id));
              });
            }}
          >
            <Field label="评分">
              <Select name="score">
                {[5, 4, 3, 2, 1].map((v) => (
                  <option key={v} value={v}>
                    {v} 分
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="我的评论">
              <Textarea name="text" required maxLength={500} />
            </Field>
            <Button type="submit">提交评价</Button>
          </form>
        )}
        {reviews.map((v, i) => (
          <article className="panel" key={String(i) + v.text}>
            {v.score} 分　{v.text}
          </article>
        ))}
      </div>
    );
  return (
    <div className="stack">
      <div className="row search">
        <Input
          value={filter}
          onChange={(e) => search(e.target.value)}
          contentBefore={<SearchRegular />}
          placeholder={dir ? "搜索类型" : "搜索梦境"}
          aria-label="搜索"
        />
        {lobby && (
          <Button
            className="directory"
            icon={dir || cat ? <ArrowLeftRegular /> : <GridRegular />}
            onClick={() => {
              if (cat) {
                choose("");
                toggle(true);
              } else toggle(!dir);
              search("");
            }}
          >
            {dir || cat ? "返回" : "类型目录"}
          </Button>
        )}
      </div>
      {busy ? (
        <output>正在读取梦境…</output>
      ) : dir ? (
        <>
          <h2>类型目录</h2>
          <div className="cards">
            {categories.filter(match).map((v) => (
              <Button
                key={v}
                onClick={() => {
                  choose(v);
                  toggle(false);
                  search("");
                }}
              >
                {v}
              </Button>
            ))}
          </div>
          {!categories.length && <p>暂无可选类型。</p>}
        </>
      ) : !lobby ? (
        <>
          <output>{notice}</output>
          {pinned.length ? (
            <>
              <div className="cards front">{pinned.slice(0, 3).map(card)}</div>
              {pinned.length > 3 && (
                <>
                  <h2>其他收藏</h2>
                  <div className="cards">{pinned.slice(3).map(card)}</div>
                </>
              )}
            </>
          ) : (
            <section className="empty">
              <h2>{filter ? "没有匹配的美梦" : "这里等着你的第一个美梦"}</h2>
              <p>把喜欢的梦境收藏在这里，前三个会排在前排。</p>
              <Button
                appearance="primary"
                iconPosition="after"
                icon={<ArrowRightRegular />}
                onClick={visit}
              >
                去梦境大厅
              </Button>
            </section>
          )}
        </>
      ) : cat || filter ? (
        <>
          <h2>{cat || "搜索结果"}</h2>
          <div className="cards">{visible.map(card)}</div>
          {!visible.length && <p>没有符合条件的梦境。</p>}
        </>
      ) : (
        <>
          <h2>精选梦境</h2>
          <div className="cards front">{visible.filter((x) => x.recommended).map(card)}</div>
          {!visible.some((x) => x.recommended) && <p>酒店还没有推荐梦境。</p>}
          <TabList selectedValue={rank} onTabSelect={(_, v) => sort(String(v.value))}>
            {["使用榜", "在线榜", "评分榜"].map((v) => (
              <Tab value={v} key={v}>
                {v}
              </Tab>
            ))}
          </TabList>
          <div className="cards">{ranked.slice(0, 3).map(card)}</div>
          {!ranked.length && (
            <small>{rank === "在线榜" ? "最近 90 秒暂无在线旅者。" : "暂无排名。"}</small>
          )}
          <h2>新梦境</h2>
          <div className="cards">{visible.map(card)}</div>
          {!visible.length && <p>还没有上架的梦境。</p>}
        </>
      )}
    </div>
  );
}
