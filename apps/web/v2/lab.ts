export function attachCanvas() {
  const frame = document.querySelector("iframe") as HTMLIFrameElement;
  const space = document.querySelector("main") as HTMLElement;
  if (!import.meta.env.DEV || !frame || !space || !frame.parentElement) throw Error("DEV_ONLY");
  const box = frame.parentElement;
  const option = (key: string) =>
    document.querySelector<HTMLInputElement | HTMLSelectElement>(`#${key}`) as HTMLInputElement;
  const keys = ["layout", "input", "density", "mode", "insets"];
  let actual = false;
  let manual = false;
  const w = option("width");
  const h = option("height");
  const layout = option("layout");
  const button = option("actual");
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
      w.value = String(Math.max(320, width));
      h.value = String(Math.max(320, height));
    }
    const width = Math.max(320, Math.min(3840, Number(w.value)));
    const height = Math.max(320, Math.min(3840, Number(h.value)));
    const scale = actual
      ? 1
      : Math.max(
          0.05,
          Math.min(1, (space.clientWidth - 40) / width, (space.clientHeight - 40) / height),
        );
    box.dataset.width = String(width * scale);
    box.dataset.height = String(height * scale);
    frame.width = String(width);
    frame.height = String(height);
    frame.dataset.scale = String(scale);
    option("rotate").disabled = layout.value === "phone";
    button.setAttribute("aria-pressed", String(actual));
    button.textContent = actual ? "适应窗口" : "原始大小";
    const status = document.querySelector("output");
    if (status) status.textContent = `${width} × ${height} · ${Math.round(scale * 100)}%`;
  }
  function apply() {
    draw();
    const view = frame.contentWindow;
    if (!view) return;
    try {
      if (view.location.origin !== location.origin || view.location.pathname !== "/") return;
      const params = new URLSearchParams();
      for (const key of keys) {
        const v = option(key).value;
        if (v) params.set(key, v);
      }
      view.history.replaceState(null, "", `/?${params}`);
      view.dispatchEvent(new Event("ddh-simulation"));
    } catch {
      /* The authentication service runs in its own origin. */
    }
  }
  for (const key of keys)
    option(key).onchange = () => {
      if (key === "layout") manual = false;
      apply();
    };
  for (const size of [w, h])
    size.onchange = () => {
      manual = true;
      apply();
    };
  option("rotate").onclick = () => {
    manual = true;
    [w.value, h.value] = [h.value, w.value];
    apply();
  };
  option("reset").onclick = () => {
    actual = false;
    manual = false;
    for (const key of keys) option(key).value = "";
    apply();
  };
  button.onclick = () => {
    actual = !actual;
    draw();
  };
  const observer = new ResizeObserver(draw);
  observer.observe(space);
  frame.addEventListener("load", apply);
  draw();
  return () => {
    observer.disconnect();
    frame.removeEventListener("load", apply);
  };
}
