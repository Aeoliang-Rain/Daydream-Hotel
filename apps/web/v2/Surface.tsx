import { type ReactNode, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";

export interface Detached {
  win: Window;
  mount: HTMLElement;
  dispose: () => void;
}
function readStyleCss(item: HTMLStyleElement): string {
  try {
    if (item.sheet && item.sheet.cssRules.length > 0) {
      return Array.from(item.sheet.cssRules, (x) => x.cssText).join("\n");
    }
  } catch {
    // Fallback to raw textContent if stylesheet rules cannot be read.
  }
  return item.textContent ?? "";
}

export function createStyleSync(sourceHead: ParentNode, into: Document): () => void {
  const styleMap = new WeakMap<HTMLStyleElement, HTMLStyleElement>();
  const links = new WeakMap<HTMLLinkElement, HTMLLinkElement>();

  return () => {
    const activeNodes = new Set<HTMLElement>();
    const desiredOrder: HTMLElement[] = [];

    for (const item of sourceHead.querySelectorAll<HTMLStyleElement | HTMLLinkElement>(
      "style,link[rel=stylesheet]",
    )) {
      if (item instanceof HTMLLinkElement) {
        const href = item.href;
        if (!href) continue;
        let link = links.get(item);
        if (!link || link.href !== href) {
          link = into.createElement("link");
          link.rel = "stylesheet";
          link.href = href;
          link.media = item.media;
          links.set(item, link);
        } else if (link.media !== item.media) {
          link.media = item.media;
        }
        activeNodes.add(link);
        desiredOrder.push(link);
      } else {
        const cssText = readStyleCss(item);
        let style = styleMap.get(item);
        if (!style) {
          style = into.createElement("style");
          style.media = item.media;
          style.textContent = cssText;
          styleMap.set(item, style);
        } else {
          if (style.media !== item.media) style.media = item.media;
          if (style.textContent !== cssText) style.textContent = cssText;
        }
        activeNodes.add(style);
        desiredOrder.push(style);
      }
    }

    for (const existing of into.head.querySelectorAll<HTMLElement>("style,link[rel=stylesheet]")) {
      if (!activeNodes.has(existing)) existing.remove();
    }

    // Match the source cascade, including mid-list insertions, moves and
    // distinct link elements that load the same URL for different media.
    let next: HTMLElement | null = null;
    for (const node of desiredOrder.reverse()) {
      if (node.parentNode !== into.head || node.nextElementSibling !== next)
        into.head.insertBefore(node, next);
      next = node;
    }
  };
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
  let styleRaf = 0;
  const syncStyles = createStyleSync(document.head, win.document);
  const syncAttributes = () => {
    if (closed || win.closed) return;
    try {
      mount.className = provider.className;
      mount.dir = provider.dir;
      mount.dataset.type = provider.dataset.type;
      mount.dataset.tone = provider.dataset.tone;
      mount.dataset.layout = provider.dataset.layout;
    } catch {
      merge();
    }
  };
  const flushStyles = () => {
    if (closed || win.closed) return;
    try {
      syncStyles();
    } catch {
      merge();
    }
  };
  const scheduleStyles = () => {
    if (closed || win.closed || styleRaf) return;
    styleRaf = requestAnimationFrame(() => {
      styleRaf = 0;
      flushStyles();
    });
  };
  const mirror = new MutationObserver(syncAttributes);
  const styles = new MutationObserver(scheduleStyles);
  const mount = provider.cloneNode(false) as HTMLElement;
  const dispose = () => {
    closed = true;
    if (styleRaf) {
      cancelAnimationFrame(styleRaf);
      styleRaf = 0;
    }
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

    syncAttributes();
    flushStyles();
    mirror.observe(provider, { attributes: true });
    styles.observe(document.head, {
      childList: true,
      subtree: true,
      characterData: true,
      attributes: true,
      attributeFilter: ["href", "media", "rel"],
    });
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
  // Reparenting the slot moves the existing nodes but loses browser focus. Keep
  // only a reference to the last text editor, never a copy of its contents.
  const editor = useRef<HTMLInputElement | HTMLTextAreaElement | null>(null);
  // React can hide the old dock before its layout effects run. A hidden
  // scroll container reports zero, so remember offsets while it is visible.
  const [offsets] = useState(() => new WeakMap<HTMLElement, { left: number; top: number }>());
  useLayoutEffect(() => {
    const remember = (e: Event) => {
      const el = e.target as HTMLElement;
      if (el.clientHeight || el.clientWidth)
        offsets.set(el, { left: el.scrollLeft, top: el.scrollTop });
    };
    const trackEditor = (event: FocusEvent) => {
      const item = event.target as HTMLElement;
      if (item.closest(".capsule")) return;
      editor.current = item.matches(
        "textarea, input:not([type]), input:is([type=text],[type=search],[type=url],[type=tel])",
      )
        ? (item as HTMLInputElement | HTMLTextAreaElement)
        : null;
    };
    slot.addEventListener("focusin", trackEditor);
    slot.addEventListener("scroll", remember, true);
    return () => {
      slot.removeEventListener("focusin", trackEditor);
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
    if (moved) {
      const field = editor.current;
      const resume =
        visible &&
        target.ownerDocument !== slot.ownerDocument &&
        field &&
        slot.contains(field) &&
        !field.disabled;
      const cursor = resume
        ? ([field.selectionStart, field.selectionEnd, field.selectionDirection] as const)
        : undefined;
      target.append(slot);
      if (field && cursor && !field.closest("[hidden], [inert]")) {
        field.focus({ preventScroll: true });
        if (cursor[0] !== null && cursor[1] !== null) {
          field.setSelectionRange(cursor[0], cursor[1], cursor[2] ?? undefined);
        }
      }
    }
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
    slot.querySelector(".programView")?.dispatchEvent(new Event("ddh-host"));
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
