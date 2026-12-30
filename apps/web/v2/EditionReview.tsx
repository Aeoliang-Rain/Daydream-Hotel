import { Button } from "@fluentui/react-components";
import { useEffect, useRef, useState } from "react";
import type { Listing } from "../../../platform/sdk/src/client";
import { AgreementPanel } from "./LegalView";

const scopes = {
  localCompute: "运行新版的本机计算模块",
  mediaPlayback: "控制你主动选择的音频播放和暂停",
  localState: "在这台设备上保存梦境数据",
  read: "读取酒店中的梦境记录",
  write: "在酒店保存梦境记录",
};

type Review = {
  entry: Listing;
  kind: "terms" | "permissions" | "window";
  changes: string[];
  modules: string[];
  openWindow?: () => boolean;
  resolve: (ok: boolean) => void;
};

export function useEditionReview() {
  const pending = useRef(new Map<string, Review>());
  const [, draw] = useState(0);
  useEffect(() => {
    const open = pending.current;
    return () => {
      for (const r of open.values()) r.resolve(false);
      open.clear();
    };
  }, []);
  const answer = (id: string, allow: boolean, expected?: Review) => {
    const current = pending.current.get(id);
    if (!current || (expected && expected !== current)) return false;
    pending.current.delete(id);
    current.resolve(allow);
    draw((i) => i + 1);
    return true;
  };
  const enqueue = (next: Omit<Review, "resolve">) =>
    new Promise<boolean>((resolve) => {
      if (pending.current.has(next.entry.id)) {
        resolve(false);
        return;
      }
      pending.current.set(next.entry.id, { ...next, resolve });
      draw((i) => i + 1);
    });
  const terms = (entry: Listing) => enqueue({ kind: "terms", entry, changes: [], modules: [] });
  const openWindow = (entry: Listing, open: () => boolean) =>
    enqueue({ kind: "window", entry, changes: [], modules: [], openWindow: open });
  const request = (entry: Listing, changes: string[], modules: string[] = []) =>
    !changes.length || changes.some((cap) => !Object.hasOwn(scopes, cap))
      ? Promise.resolve(false)
      : enqueue({ kind: "permissions", entry, changes, modules });
  const render = (id: string) => {
    const item = pending.current.get(id);
    if (!item) return null;
    const { entry, changes, modules } = item;
    if (item.kind === "terms") {
      return (
        <aside className="panel editionReview" aria-label="确认本版梦境协议" data-private="">
          <h2>确认本版梦境协议</h2>
          <p>
            <bdi>{entry.title}</bdi> · {entry.version} · {entry.digest.slice(0, 12)}
          </p>
          <p>确认协议后会另行核对权限。暂不接受时，输入内容保留在本窗口。</p>
          <Button onClick={() => answer(id, false, item)}>暂不接受</Button>
          <AgreementPanel
            key={entry.digest}
            dream={id}
            digest={entry.digest}
            onReady={(ok) => {
              if (ok) answer(id, true, item);
            }}
            onWithdraw={() => answer(id, false, item)}
          />
        </aside>
      );
    }
    if (item.kind === "window") {
      return (
        <aside className="panel editionReview" aria-label="切换到独立窗口">
          <h2>此版本需要独立窗口</h2>
          <p>
            打开独立窗口后继续使用「<bdi>{entry.title}</bdi>」。
          </p>
          <Button onClick={() => answer(id, false, item)}>取消</Button>
          <Button
            appearance="primary"
            onClick={() => {
              if (pending.current.get(id) === item) answer(id, item.openWindow?.() === true, item);
            }}
          >
            打开独立窗口
          </Button>
        </aside>
      );
    }
    return (
      <aside className="panel editionReview" aria-label="核对新版权限" data-private="">
        <h2>核对新版权限</h2>
        <p>
          <bdi>{entry.title}</bdi> · <bdi>{entry.version}</bdi> · {entry.digest.slice(0, 12)}
        </p>
        <p>打开新版需要你确认以下权限。其他授权保持原有范围。</p>
        <ul>
          {changes.map((cap) => (
            <li key={cap}>
              {cap === "read" && !entry.manifest.managedRecords
                ? "读取造梦者发布的公开内容及附件"
                : scopes[cap as keyof typeof scopes]}
            </li>
          ))}
        </ul>
        {changes.includes("localCompute") && modules.length > 0 && (
          <p>需复核的本机模块 · {modules.join("、")}</p>
        )}
        {changes.some((cap) => cap === "localCompute" || cap === "localState") && (
          <p>
            本次新增的本机计算与存储授权仅在本次运行有效。需要离线使用时请到详情页选择持久授权。
          </p>
        )}
        <div className="row">
          <Button onClick={() => answer(id, false, item)}>暂不授权</Button>
          <Button appearance="primary" onClick={() => answer(id, true, item)}>
            同意并打开新版
          </Button>
        </div>
      </aside>
    );
  };
  return { request, terms, openWindow, render, cancel: (id: string) => answer(id, false) };
}
