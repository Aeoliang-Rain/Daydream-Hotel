import { type ReactNode, useLayoutEffect, useState } from "react";
import { createPortal } from "react-dom";

export interface Detached {
  win: Window;
  mount: HTMLElement;
  dispose: () => void;
}
function copyStyles(into: Document) {
  const group = into.createDocumentFragment();
  for (const item of document.head.querySelectorAll<HTMLStyleElement | HTMLLinkElement>(
    "style,link[rel=stylesheet]",
  )) {
    if (item instanceof HTMLLinkElement) {
      const link = into.createElement("link");
      link.rel = "stylesheet";
      link.href = item.href;
      link.media = item.media;
      group.append(link);
    } else {
      const style = into.createElement("style");
      style.media = item.media;
      // Fluent's atomic style sheets can be populated with insertRule.
      style.textContent = item.sheet
        ? Array.from(item.sheet.cssRules, (x) => x.cssText).join("\n")
        : item.textContent;
      group.append(style);
    }
  }
  for (const s of into.head.querySelectorAll("style,link[rel=stylesheet]")) s.remove();
  into.head.append(group);
}

// Only the host can create a blank, same-origin surface. No credentials,
// authorization parameters or guest-supplied URL are passed to window.open.
export function detach(
  title: string,
  merge: () => void,
  size?: { width: number; height: number },
): Detached | null {
  const provider = document.querySelector<HTMLElement>(".sky");
  if (!provider) return null;
  const win = window.open(
    "about:blank",
    "_blank",
    `popup,width=${size?.width ?? 790},height=${size?.height ?? 820},resizable=yes`,
  );
  if (!win) return null;
  let closed = false;
  const mirror = new MutationObserver(() => sync());
  const styles = new MutationObserver(() => sync());
  const mount = provider.cloneNode(false) as HTMLElement;
  const sync = () => {
    if (closed || win.closed) return;
    try {
      mount.className = provider.className;
      mount.dir = provider.dir;
      mount.dataset.type = provider.dataset.type;
      mount.dataset.tone = provider.dataset.tone;
      mount.dataset.layout = provider.dataset.layout;
      copyStyles(win.document);
    } catch {
      merge();
    }
  };
  const dispose = () => {
    closed = true;
    mirror.disconnect();
    styles.disconnect();
    window.removeEventListener("pagehide", dispose);
    if (!win.closed) win.close();
  };
  try {
    win.opener = null;
    win.document.documentElement.lang = document.documentElement.lang;
    win.document.title = `${title} · 白日梦酒店`;
    win.document.body.append(mount);

    sync();
    mirror.observe(provider, { attributes: true });
    styles.observe(document.head, { childList: true, subtree: true, characterData: true });
    win.addEventListener(
      "pagehide",
      () => {
        if (!closed) merge();
      },
      { once: true },
    );
    window.addEventListener("pagehide", dispose);
    return { win, mount, dispose };
  } catch {
    dispose();
    return null;
  }
}

// Moving this stable container keeps React subscriptions and the SDK alive.
export function Surface({
  to,
  mode,
  children,
  visible,
  insets,
}: {
  to: HTMLElement | null;
  mode: string;
  visible: boolean;
  insets: boolean;
  children: ReactNode;
}) {
  const [home] = useState(() => document.createElement("div"));
  const [slot] = useState(() => document.createElement("div"));
  // React can hide the old dock before its layout effects run. A hidden
  // scroll container reports zero, so remember offsets while it is visible.
  const [offsets] = useState(() => new WeakMap<HTMLElement, { left: number; top: number }>());
  useLayoutEffect(() => {
    const remember = (e: Event) => {
      const el = e.target as HTMLElement;
      if (el.clientHeight || el.clientWidth)
        offsets.set(el, { left: el.scrollLeft, top: el.scrollTop });
    };
    slot.addEventListener("scroll", remember, true);
    return () => {
      slot.removeEventListener("scroll", remember, true);
      slot.remove();
      home.remove();
    };
  }, [home, slot, offsets]);
  useLayoutEffect(() => {
    const target = to ?? home;
    slot.className = "dreamSlot";
    slot.dataset.mode = mode;
    slot.hidden = !visible;
    slot.toggleAttribute("data-notch", insets);
    const moved = slot.parentNode !== target;
    if (moved) target.append(slot);
    const restore = () => {
      if (!visible || slot.parentNode !== target) return;
      for (const el of slot.querySelectorAll<HTMLElement>("*")) {
        const saved = offsets.get(el);
        if (saved) el.scrollTo({ ...saved, behavior: "instant" });
      }
    };
    restore();
    const styles = moved
      ? Array.from(
          target.ownerDocument.querySelectorAll<HTMLLinkElement>("link[rel=stylesheet]"),
        ).filter((link) => !link.sheet)
      : [];
    for (const link of styles) link.addEventListener("load", restore, { once: true });
    slot.querySelector(".library")?.dispatchEvent(new Event("ddh-host"));
    return () => {
      for (const link of styles) link.removeEventListener("load", restore);
    };
  }, [home, slot, to, mode, visible, insets, offsets]);
  return (
    <>
      <div
        hidden={!!to || !visible}
        className="homeSlot"
        ref={(el) => {
          if (el && el.firstChild !== home) el.append(home);
        }}
      />
      {createPortal(children, slot)}
    </>
  );
}
