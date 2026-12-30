/* global HOTEL_ORIGIN, browser */
(() => {
  if (location.origin !== HOTEL_ORIGIN || window.top !== window) return;
  const product = /^\/(traveler|studio|admin)\/(?:index\.html)?$/.exec(location.pathname)?.[1];
  if (!product) return;

  async function send(op, url) {
    try {
      return (await browser.runtime.sendMessage({ op, url })) === true;
    } catch {
      return false;
    }
  }
  window.addEventListener("message", (event) => {
    const data = event.data;
    if (
      event.source !== window ||
      event.origin !== HOTEL_ORIGIN ||
      !data ||
      typeof data.id !== "string" ||
      data.id.length !== 36 ||
      typeof data.url !== "string"
    )
      return;
    const op =
      data.type === "ddh-container-login"
        ? "login"
        : data.type === "ddh-container-prompt"
          ? "prompt"
          : undefined;
    if (!op) return;
    void send(op, data.url).then((ok) =>
      window.postMessage({ type: "ddh-container-result", id: data.id, ok }, HOTEL_ORIGIN),
    );
  });
  // A user may reopen a pending approval from its displayed link.
  document.addEventListener(
    "click",
    (event) => {
      if (!event.isTrusted || !(event.target instanceof Element)) return;
      const link = event.target.closest("a[href]");
      if (!link) return;
      const u = new URL(link.href, location.href);
      if (u.origin !== HOTEL_ORIGIN || u.search || u.hash) return;
      if (
        !/^\/_ddh\/(manage|privacy)\/[0-9a-f-]{36}$/.test(u.pathname) &&
        u.pathname !== "/" + product + "/client/permissions"
      )
        return;
      event.preventDefault();
      event.stopImmediatePropagation();
      void send("prompt", u.href);
    },
    true,
  );
})();
