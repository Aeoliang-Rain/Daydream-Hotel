import { Button, Field, Tab, TabList, Textarea } from "@fluentui/react-components";
import {
  ArrowMaximizeRegular,
  ArrowMinimizeRegular,
  BookOpenRegular,
  DismissRegular,
} from "@fluentui/react-icons";
import { type ReactNode, useEffect, useRef, useState } from "react";
import type { Listing } from "../../../platform/sdk/src/client";
import { bindHost } from "../../../platform/sdk/src/host";
import {
  type Environment,
  type Snapshot,
  type Update,
  dream,
  manifestVersion,
  sdkVersion,
  supportsLibrary,
} from "../../../platform/sdk/src/index";
import { Attachments } from "./Attachments";
import { native, rpc } from "./connection";
import "./runtime.css";
interface Library {
  format: "daydream.library/1";
  sdk: 1 | 2 | 3 | 4;
  version: string;
  books: { title: string; author: string }[];
}
export type Opened = { entry: Listing; data: Library; notes: boolean };
export const supported = (entry: Listing) =>
  !!entry.manifest && supportsLibrary(entry.manifest, entry.protocols);
const identity = (entry: Listing) => ({
  dream: entry.id,
  version: entry.version,
  digest: entry.digest,
  sdk: entry.manifest.sdk as Library["sdk"],
  hostSdkVersion: sdkVersion,
  protocolVersion: entry.manifest.sdk,
  manifestVersion,
});
export async function start(entry: Listing, notes: boolean) {
  if (!supported(entry)) throw Error("SDK_INCOMPATIBLE");
  const { result } = await rpc<{ result: Library }>("open", identity(entry));
  if (
    !supportsLibrary({ ...result }, entry.protocols) ||
    result.version !== entry.version ||
    result.sdk !== entry.manifest.sdk
  )
    throw Error("INVALID_PACKAGE");
  return { entry, data: result, notes };
}
export function Permission({
  entry,
  show,
  run,
}: {
  entry: Listing;
  show: (v: Opened | null) => void;
  run: (fn: () => Promise<unknown>) => void;
}) {
  const [grants, set] = useState<string[] | null>(null);
  const [busy, wait] = useState(false);
  const [notes, change] = useState(false);
  const id = entry.id;
  useEffect(() => {
    if (!supported(entry)) return;
    let live = true;
    run(async () => {
      const v = await rpc<string[]>("permissions", { dream: id });
      if (live) {
        set(v);
        change(v.includes("read") && v.includes("write"));
      }
    });
    return () => {
      live = false;
    };
  }, [id, entry, run]);
  if (!supported(entry))
    return <output>此梦境需要当前客户端尚未提供的运行环境。仍可收藏或评价。</output>;
  function update(open: boolean) {
    wait(true);
    run(async () => {
      try {
        if (!open) {
          await rpc("revoke", { dream: id, cap: "open" });
          show(null);
          set([]);
          change(false);
          return;
        }
        const current = grants ?? [];
        for (const cap of ["open", "read", "write"]) {
          const want = cap === "open" || notes;
          if (want !== current.includes(cap))
            await rpc(want ? "grant" : "revoke", { dream: id, cap });
        }
        set(notes ? ["open", "read", "write"] : ["open"]);
        show(await start(entry, notes));
      } finally {
        wait(false);
      }
    });
  }
  return (
    <section className="stack panel">
      <h2>书库梦境</h2>
      <p>打开后，酒店会记录最近使用时间以统计使用人数和在线人数。你可以随时撤销授权。</p>
      <label>
        <input
          type="checkbox"
          checked={notes}
          disabled={!grants || busy}
          onChange={(e) => change(e.target.checked)}
        />{" "}
        允许读写我在此梦境的阅读笔记
      </label>
      <div className="row">
        <Button appearance="primary" disabled={!grants || busy} onClick={() => update(true)}>
          {grants?.includes("open") ? "打开梦境" : "授权并打开"}
        </Button>
        {grants?.includes("open") && (
          <Button disabled={busy} onClick={() => update(false)}>
            撤销授权并关闭
          </Button>
        )}
      </div>
    </section>
  );
}
function snapshot(node: HTMLElement, full: boolean): Snapshot {
  const rect = node.getBoundingClientRect();
  const width = Math.round(rect.width);
  const height = Math.round(rect.height);
  const touch = matchMedia("(any-pointer:coarse)").matches;
  const device = touch
    ? Math.min(screen.width, screen.height) < 600
      ? "phone"
      : "tablet"
    : "desktop";
  const actual: Environment = {
    platform: native ? (/Android/i.test(navigator.userAgent) ? "android" : "windows") : "web",
    device,
    layout: width < 540 ? "phone" : width < 900 ? "tablet" : "desktop",
    mode: full ? "fullscreen" : "split",
    input: touch
      ? matchMedia("(any-pointer:fine)").matches
        ? ["touch", "pointer"]
        : ["touch"]
      : ["pointer"],
    density: touch ? "touch" : "compact",
    width,
    height,
    orientation: width > height ? "landscape" : "portrait",
    safeArea: { left: 0, top: 0, right: 0, bottom: 0 },
    capsule: null,
    visible: !document.hidden && width > 0 && height > 0,
    stage: import.meta.env.DEV ? "debug" : "live",
  };
  const effective = structuredClone(actual);
  if (import.meta.env.DEV) {
    const params = new URLSearchParams(location.search);
    const layout = params.get("layout");
    const input = params.get("input");
    const density = params.get("density");
    if (layout === "phone" || layout === "tablet" || layout === "desktop")
      effective.layout = layout;
    if (input === "touch" || input === "pointer" || input === "pen") effective.input = [input];
    const mode = params.get("mode");
    if (mode === "split" || mode === "fullscreen" || mode === "window") effective.mode = mode;
    if (input === "mixed") effective.input = ["touch", "pointer", "pen"];
    if (density === "touch" || density === "compact") effective.density = density;
    if (JSON.stringify(effective) !== JSON.stringify(actual)) effective.stage = "simulation";
  }
  return { actualEnvironment: actual, effectiveEnvironment: effective };
}
function LibraryView({
  value,
  quit,
  renew,
}: { value: Opened; quit: () => void; renew: () => Promise<void> }) {
  const ref = useRef<HTMLElement>(null);
  const [note, edit] = useState("");
  const [revision, set] = useState<number | null>(null);
  const [status, tell] = useState("");
  const [pending, wait] = useState(false);
  const [update, notify] = useState<Update | null>(null);
  const [attachments, expose] = useState<ReturnType<typeof dream>["files"]>();
  const handle = useRef<ReturnType<typeof dream> | null>(null);
  const callbacks = useRef({ quit, renew });
  callbacks.current = { quit, renew };
  useEffect(() => {
    const node = ref.current;
    if (!node) return;
    let live = true;
    let replacing = false;
    const host = bindHost(
      identity(value.entry),
      snapshot(node, node.closest("[data-full=true]") !== null),
      () => rpc("capabilities", { dream: value.entry.id }),
      rpc,
      async () => {
        await callbacks.current.renew();
        replacing = true;
      },
      () => {
        if (live && !replacing) callbacks.current.quit();
      },
    );
    const sdk = dream(host.bridge);
    handle.current = sdk;
    expose(sdk.files);
    const resize = () => host.resize(snapshot(node, node.closest("[data-full=true]") !== null));
    const observer = new ResizeObserver(resize);
    observer.observe(node);
    if (import.meta.env.DEV) window.addEventListener("ddh-simulation", resize);
    document.addEventListener("visibilitychange", resize);
    sdk.app.onUpdateAvailable(notify);
    sdk.app.onUpdateRequired(notify);
    const check = () =>
      sdk.app.checkUpdate().catch((e) => {
        if (!live) return;
        if (
          [
            "DENIED",
            "CAPABILITY_DISABLED",
            "APPROVAL_REQUIRED",
            "POLICY_DENIED",
            "SIGNED_OUT",
            "INVALID_PACKAGE",
            "UNVERIFIED_BUILD",
          ].includes(e.message)
        )
          host.close();
        else if (e.message === "DATA_GENERATION_CHANGED") {
          set(null);
          tell("数据已回档，请复制草稿后重新打开。");
        } else if (e.message !== "UPDATE_REQUIRED") tell("暂时无法检查版本，请检查网络。");
      });
    const id = setInterval(check, 30000);
    if (value.notes)
      void sdk.records
        .read<string>("reading-notes")
        .then((v) => {
          if (live) {
            edit(typeof v.value === "string" ? v.value : "");
            set(v.revision);
          }
        })
        .catch(() => {
          if (live) tell("未能读取笔记。请检查权限后重新打开。");
        });
    return () => {
      live = false;
      host.close();
      handle.current = null;
      observer.disconnect();
      if (import.meta.env.DEV) window.removeEventListener("ddh-simulation", resize);
      clearInterval(id);
      document.removeEventListener("visibilitychange", resize);
    };
  }, [value]);

  async function save() {
    if (!handle.current || revision === null || pending) return;
    wait(true);
    try {
      const result = await handle.current.records.write("reading-notes", note, revision);
      set(result.revision);
      tell("已保存");
    } catch (e) {
      const cause = e instanceof Error ? e.message : "";
      if (cause === "DENIED") {
        callbacks.current.quit();
        return;
      }
      tell(
        cause === "WRITE_CONFLICT"
          ? "笔记已在其他地方更新，请先复制草稿再重新打开。"
          : "未能保存，请先保留这份草稿。",
      );
    } finally {
      wait(false);
    }
  }
  return (
    <article className="library stack" ref={ref}>
      {update && (
        <div className="panel">
          <p>
            {update.state === "UPDATE_REQUIRED"
              ? "版本已过期，请复制草稿，30 秒后将重新打开。"
              : "有新版可用。"}
          </p>
          <Button onClick={() => void handle.current?.app.restart().catch(() => {})}>
            重新打开
          </Button>
        </div>
      )}
      <h2>{value.entry.title}</h2>
      {value.data.books.map((book, i) => (
        <div className="bookLine" key={String(i) + book.title}>
          <BookOpenRegular />
          <span>
            <strong>{book.title}</strong>
            <small>{book.author}</small>
          </span>
        </div>
      ))}
      {value.notes && (
        <>
          <Field label="阅读笔记">
            <Textarea
              value={note}
              rows={5}
              maxLength={8000}
              disabled={revision === null || pending}
              onChange={(e) => {
                edit(e.target.value);
                tell("");
              }}
            />
          </Field>
          <Button
            appearance="primary"
            onClick={save}
            disabled={revision === null || pending || update?.state === "UPDATE_REQUIRED"}
          >
            保存笔记
          </Button>
        </>
      )}
      <output>{status}</output>
      {attachments && <Attachments files={attachments} dreamId={value.entry.id} />}
    </article>
  );
}
export function Workspace({
  children,
  layout,
  width,
  simulation,
}: {
  simulation: string;
  children: (open: (id: string, v: Opened | null) => void) => ReactNode;
  layout: string;
  width: number;
}) {
  const [tabs, set] = useState<Opened[]>([]);
  const [selected, choose] = useState("");
  const [percent, ratio] = useState(49);
  const [override, mode] = useState<boolean | null>(null);
  const active = tabs.find((t) => t.entry.id === selected) ?? tabs[0];
  const auto = layout === "phone" || width < 700 || (layout === "tablet" && width < innerHeight);
  const forced = import.meta.env.DEV && ["split", "fullscreen", "window"].includes(simulation);
  const full = active && (forced ? simulation !== "split" : width < 560 || (override ?? auto));
  const show = (id: string, v: Opened | null, replace = false) => {
    set((prev) => {
      if (!v) return prev.filter((t) => t.entry.id !== id);
      if (!prev.some((t) => t.entry.id === id)) return [...prev, v];
      return prev.map((t) => (t.entry.id === id && (replace || t.notes !== v.notes) ? v : t));
    });
    if (v) choose(id);
    else void rpc("close", { dream: id }).catch(() => {});
  };
  const resize = (n: number) => ratio(Math.min(68, Math.max(35, n)));
  return (
    <div className="desk" data-full={Boolean(full)}>
      <div
        className="hotelPane"
        data-width={active ? Math.round((percent * width) / 100) : "auto"}
        hidden={Boolean(full)}
      >
        {children(show)}
      </div>
      {active && (
        <>
          {!full && (
            <input
              type="range"
              className="splitGrip"
              aria-label="酒店宽度"
              min={35}
              max={68}
              value={percent}
              onPointerDown={(e) => {
                e.preventDefault();
                e.currentTarget.setPointerCapture(e.pointerId);
              }}
              onPointerMove={(e) => {
                if (e.currentTarget.hasPointerCapture(e.pointerId))
                  resize((100 * e.clientX) / innerWidth);
              }}
              onChange={(e) => resize(Number(e.target.value))}
            />
          )}
          <aside className="dreamPane">
            <div className="hostBar">
              <TabList
                aria-label="运行中的梦境"
                selectedValue={active.entry.id}
                onTabSelect={(_, d) => choose(String(d.value))}
              >
                {tabs.map(({ entry }) => (
                  <Tab key={entry.id} value={entry.id}>
                    {entry.title}
                  </Tab>
                ))}
              </TabList>
              <div className="capsule">
                {!forced && width >= 560 && (
                  <Button
                    appearance="subtle"
                    icon={full ? <ArrowMinimizeRegular /> : <ArrowMaximizeRegular />}
                    aria-label={full ? "返回分栏" : "梦境全屏"}
                    onClick={() => mode(!full)}
                  />
                )}
                <Button
                  appearance="subtle"
                  icon={<DismissRegular />}
                  aria-label="关闭梦境"
                  onClick={() => show(active.entry.id, null)}
                />
              </div>
            </div>
            {tabs.map((t) => (
              <div className="dreamSlot" key={t.entry.id} hidden={t !== active}>
                <LibraryView
                  value={t}
                  quit={() => show(t.entry.id, null)}
                  renew={async () => {
                    const entry = (await rpc<Listing[]>("catalog")).find(
                      (a) => a.id === t.entry.id,
                    );
                    if (!entry) throw Error("UNAVAILABLE");
                    const next = await start(entry, t.notes);
                    set((prev) => prev.map((item) => (item === t ? next : item)));
                  }}
                />
              </div>
            ))}
          </aside>
        </>
      )}
    </div>
  );
}
