// The visit cookie is HttpOnly and shared by tabs. A page ID is only a
// liveness hint, with no authority to read data or renew the login itself.
export function watchWebVisit(context: string, changed: () => void) {
  let page: string | undefined;
  let sending: AbortController | undefined;
  const report = async (id: string, closing: boolean) => {
    const request = new AbortController();
    if (!closing) sending = request;
    const timer = setTimeout(() => request.abort(), 10_000);
    try {
      // The Worker may already be stopping on pagehide. Use a small
      // same-origin keepalive request for this account lifecycle signal.
      const response = await fetch("./client/accounts", {
        method: "POST",
        cache: "no-store",
        credentials: "same-origin",
        redirect: "error",
        keepalive: closing,
        headers: {
          "Content-Type": "application/json",
          "X-Daydream": "4",
          "X-Daydream-Context": context,
        },
        body: JSON.stringify({ action: "presence", page: id, closing }),
        signal: request.signal,
      });
      if (!closing && id === page && (response.status === 401 || response.status === 409)) {
        page = undefined;
        changed();
      }
    } catch {
      // A network failure is not evidence of an account change. The server
      // separately bounds silent tabs, including abrupt browser termination.
    } finally {
      clearTimeout(timer);
      if (sending === request) sending = undefined;
    }
  };
  const touch = () => {
    if (page && !sending) void report(page, false);
  };
  const open = () => {
    page ??= crypto.randomUUID();
    touch();
  };
  const leave = () => {
    if (!page) return;
    const old = page;
    page = undefined;
    sending?.abort();
    sending = undefined;
    void report(old, true);
  };
  open();
  const timer = setInterval(touch, 30_000);
  window.addEventListener("pagehide", leave);
  window.addEventListener("pageshow", open);
  window.addEventListener("focus", touch);
  document.addEventListener("visibilitychange", touch);
  return () => {
    clearInterval(timer);
    window.removeEventListener("pagehide", leave);
    window.removeEventListener("pageshow", open);
    window.removeEventListener("focus", touch);
    document.removeEventListener("visibilitychange", touch);
    leave();
  };
}
