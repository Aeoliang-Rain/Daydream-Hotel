import { Button } from "@fluentui/react-components";
import { useEffect, useState } from "react";
import "./inspect.css";
function path(node: Element) {
  const parts: string[] = [];
  let current: Element | null = node;
  while (current && current.id !== "root" && parts.length < 12) {
    const parentNode: Element | null = current.parentElement;
    const index = parentNode ? Array.from(parentNode.children).indexOf(current) + 1 : 1;
    parts.unshift(`${current.localName}:nth-child(${index})`);
    current = parentNode;
  }
  return parts.join(" > ");
}
export function Inspector() {
  const [top, move] = useState(false);
  const [picking, pick] = useState(false);
  const [result, set] = useState("");
  const [message, tell] = useState("");
  useEffect(() => {
    if (!picking) return;
    let previous: Element | null = null;
    const hit = (e: MouseEvent) => {
      const t = e.target;
      return t instanceof Element && !t.closest(".inspectDock") ? t : null;
    };
    function focus(e: MouseEvent) {
      const t = hit(e);
      previous?.removeAttribute("data-picked");
      previous = t;
      t?.setAttribute("data-picked", "");
    }
    function choose(e: MouseEvent) {
      const t = hit(e);
      if (!t) return;
      e.preventDefault();
      e.stopImmediatePropagation();
      const node = t.closest("button,input,textarea,a,[role=tab],select") ?? t;
      const area = node.getBoundingClientRect();
      set(
        JSON.stringify({
          product: import.meta.env.VITE_PRODUCT,
          layout: document.querySelector(".sky")?.getAttribute("data-layout"),
          viewport: [innerWidth, innerHeight],
          input: new URLSearchParams(location.search).get("input") ?? "auto",
          density: document.querySelector(".sky")?.getAttribute("data-type"),
          mode: new URLSearchParams(location.search).get("mode") ?? "auto",
          rect: [area.x, area.y, area.width, area.height].map(Math.round),
          control: path(node),
        }),
      );
      tell("");
      pick(false);
    }
    const escapePick = (e: KeyboardEvent) => {
      if (e.key === "Escape") pick(false);
    };
    document.addEventListener("mousemove", focus, true);
    document.addEventListener("click", choose, true);
    document.addEventListener("keydown", escapePick, true);
    return () => {
      previous?.removeAttribute("data-picked");
      document.removeEventListener("mousemove", focus, true);
      document.removeEventListener("click", choose, true);
      document.removeEventListener("keydown", escapePick, true);
    };
  }, [picking]);
  return (
    <div className="inspectDock" data-top={top}>
      <Button appearance="subtle" onClick={() => move(!top)}>
        {top ? "移到底部" : "移到顶部"}
      </Button>
      <Button onClick={() => pick(!picking)}>{picking ? "取消指认" : "指认控件"}</Button>
      {result && (
        <>
          <input aria-label="指认信息" readOnly value={result} onFocus={(e) => e.target.select()} />
          <Button
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(result);
                tell("已复制");
              } catch {
                tell("请手动复制");
              }
            }}
          >
            复制位置
          </Button>
          <output>{message}</output>
          <Button onClick={() => set("")}>收起</Button>
        </>
      )}
    </div>
  );
}
