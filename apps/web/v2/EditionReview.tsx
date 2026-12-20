import { Button } from "@fluentui/react-components";
import { useEffect, useRef, useState } from "react";
import type { Listing } from "../../../platform/sdk/src/client";

const scopes = {
  localCompute: "运行新版的本机计算模块",
  mediaPlayback: "控制你主动选择的音频播放和暂停",
  localState: "在这台设备上保存梦境数据",
  read: "读取酒店中的梦境记录",
  write: "在酒店保存梦境记录",
};

type Review = {
  entry: Listing;
  changes: string[];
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
    if (!current || (expected && expected !== current)) return;
    pending.current.delete(id);
    current.resolve(allow);
    draw((i) => i + 1);
  };
  const request = (entry: Listing, changes: string[]) =>
    new Promise<boolean>((resolve) => {
      if (
        !changes.length ||
        changes.some((cap) => !Object.hasOwn(scopes, cap)) ||
        pending.current.has(entry.id)
      ) {
        resolve(false);
        return;
      }
      pending.current.set(entry.id, { entry, changes, resolve });
      draw((i) => i + 1);
    });
  const render = (id: string) => {
    const item = pending.current.get(id);
    if (!item) return null;
    const { entry, changes } = item;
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
        <div className="row">
          <Button onClick={() => answer(id, false, item)}>暂不授权</Button>
          <Button appearance="primary" onClick={() => answer(id, true, item)}>
            同意并打开新版
          </Button>
        </div>
      </aside>
    );
  };
  return { request, render, cancel: (id: string) => answer(id, false) };
}
