import type { Snapshot } from "../../../platform/sdk/src/index";

export function attachCanvas() {
  const frame = document.querySelector("iframe") as HTMLIFrameElement;
  const space = document.querySelector("main") as HTMLElement;
  if (!import.meta.env.DEV || !frame || !space || !frame.parentElement) throw Error("DEV_ONLY");
  const box = frame.parentElement;
  const option = (key: string) =>
    document.querySelector<HTMLInputElement | HTMLSelectElement>(`#${key}`) as HTMLInputElement;
  const keys = ["layout", "content", "input", "density", "mode", "insets"];
  let actual = false;
  let manual = false;
  let phoneDream = false;
  const w = option("width");
  const h = option("height");
  const layout = option("layout");
  const button = option("actual");
  const rotate = option("rotate");
  const cleanups: (() => void)[] = [];
  const dimension = (n: string) => Math.max(320, Math.min(3840, Math.round(Number(n) || 320)));
  function draw() {
    if (!manual) {
      const [width, height] =
        layout.value === "phone"
          ? [390, 844]
          : layout.value === "tablet"
            ? [1024, 768]
            : layout.value === "desktop"
              ? [1440, 900]
              : [space.clientWidth - 40, space.clientHeight - 40];
      w.value = String(width);
      h.value = String(height);
    }
    let width = dimension(w.value);
    let height = dimension(h.value);
    const lock = layout.value === "phone" && !phoneDream;
    if (lock && width > height) [width, height] = [height, width];
    w.value = String(width);
    h.value = String(height);
    const scale = actual
      ? 1
      : Math.max(
          0.05,
          Math.min(1, (space.clientWidth - 40) / width, (space.clientHeight - 40) / height),
        );
    const scaleStep = Math.max(5, Math.min(100, Math.round((scale * 100) / 5) * 5));
    box.dataset.width = String(width * scale);
    box.dataset.height = String(height * scale);
    frame.width = String(width);
    frame.height = String(height);
    frame.dataset.scale = String(scale);
    frame.dataset.scalePct = String(scaleStep);
    rotate.disabled = lock;
    rotate.title = lock ? "手机酒店保持竖屏。打开全屏梦境后可交换宽高。" : "交换当前画布的宽高";
    button.setAttribute("aria-pressed", String(actual));
    button.textContent = actual ? "适应窗口" : "原始大小";
    const status = document.querySelector("output");
    if (status) status.textContent = `${width} × ${height} · ${Math.round(scale * 100)}%`;
  }
  function app() {
    const view = frame.contentWindow;
    try {
      if (view && view.location.origin === location.origin && view.location.pathname === "/")
        return view;
    } catch {
      /* Authentication is isolated from the debug frame. */
    }
  }
  function apply() {
    draw();
    const view = app();
    if (!view) return;
    const url = new URL(view.location.href);
    for (const key of keys) {
      const v = option(key).value;
      if (v) url.searchParams.set(key, v);
      else url.searchParams.delete(key);
    }
    if (manual) url.searchParams.set("size", "manual");
    else url.searchParams.delete("size");
    view.history.replaceState(view.history.state, "", url);
    view.dispatchEvent(new Event("ddh-simulation"));
  }
  function bind(el: HTMLElement, kind: string, listener: () => void) {
    el.addEventListener(kind, listener);
    cleanups.push(() => el.removeEventListener(kind, listener));
  }
  for (const key of keys)
    bind(option(key), "change", () => {
      if (key === "layout") manual = false;
      apply();
    });
  for (const size of [w, h])
    bind(size, "change", () => {
      manual = true;
      apply();
    });
  bind(rotate, "click", () => {
    manual = true;
    [w.value, h.value] = [h.value, w.value];
    apply();
  });
  bind(option("reset"), "click", () => {
    actual = false;
    manual = false;
    for (const key of keys) option(key).value = "";
    apply();
  });
  bind(button, "click", () => {
    actual = !actual;
    draw();
  });
  const observer = new ResizeObserver(draw);
  observer.observe(space);

  const inside = new MutationObserver(inspect);
  function inspect() {
    const doc = app()?.document;
    const slots = Array.from(doc?.querySelectorAll<HTMLElement>(".dreamSlot:not([hidden])") ?? []);
    const allowed = slots.some(
      (s) => s.dataset.mode === "fullscreen" && s.getBoundingClientRect().width > 0,
    );
    if (allowed !== phoneDream) {
      phoneDream = allowed;
      draw();
    }
    const snapshots: Snapshot[] = slots.flatMap((s) => {
      if (!s.dataset.previewEnv) return [];
      try {
        return [JSON.parse(s.dataset.previewEnv)];
      } catch {
        return [];
      }
    });
    for (const key of ["actualEnvironment", "effectiveEnvironment"] as const) {
      const out = document.getElementById(key);
      if (!out) continue;
      const values = snapshots
        .filter((s) => s[key]?.visible)
        .map((s) => JSON.stringify(s[key], null, 2));
      const text = values.join("\n\n") || "打开梦境后显示。";
      if (out.textContent !== text) out.textContent = text;
    }
  }
  function watch() {
    inside.disconnect();
    const doc = app()?.document;
    if (doc)
      inside.observe(doc, {
        attributes: true,
        childList: true,
        subtree: true,
        attributeFilter: ["hidden", "data-preview-env", "data-mode"],
      });
    apply();
    inspect();
  }
  bind(frame, "load", watch);
  watch();
  return () => {
    observer.disconnect();
    inside.disconnect();
    for (const close of cleanups) close();
  };
}
