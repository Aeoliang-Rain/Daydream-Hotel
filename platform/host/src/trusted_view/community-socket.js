// This file is installed only in a new, isolated Studio community window.
(() => {
  if (window !== top || location.protocol !== "https:") return;
  // Shared workers outlive individual documents and have no authenticated
  // resource handler in this window. Report that limitation before Forgejo
  // selects its notification mechanism so it uses its own same-origin poll.
  Object.defineProperty(window, "SharedWorker", { value: undefined, configurable: false, writable: false });
  const call = async (action, body = "") => {
    const result = await fetch("/.daydream-community/socket/" + action, {
      method: "POST", body, cache: "no-store", credentials: "omit", redirect: "error",
      headers: { "x-community-socket": "1", "content-type": "application/octet-stream" },
    });
    if (!result.ok) throw new Error("COMMUNITY_UNAVAILABLE");
    return result;
  };
  class CommunitySocket extends EventTarget {
    #id;
    #queue = Promise.resolve();
    binaryType = "blob";
    readyState = 0;
    protocol = "";
    extensions = "";
    bufferedAmount = 0;
    onopen = null;
    onerror = null;
    onclose = null;
    onmessage = null;
    constructor(input, protocols = []) {
      super();
      const url = new URL(input, location.href);
      if (url.protocol === "https:") url.protocol = "wss:";
      if (url.protocol !== "wss:" || url.host !== location.host || url.username || url.password || url.hash)
        throw new DOMException("Invalid socket target", "SecurityError");
      if (typeof protocols === "string") protocols = [protocols];
      this.url = url.href;
      this.#listen(protocols).catch(() => this.#end(false));
    }
    #emit(event) {
      this.dispatchEvent(event);
      const callback = this["on" + event.type];
      if (typeof callback === "function") callback.call(this, event);
    }
    #end(clean) {
      if (this.readyState === 3) return;
      this.readyState = 3;
      if (!clean) this.#emit(new Event("error"));
      this.#emit(new CloseEvent("close", { code: clean ? 1000 : 1006, wasClean: clean }));
    }
    async #listen(protocols) {
      const reply = await call("open", JSON.stringify({ url: this.url, protocols }));
      const { id, protocol } = await reply.json();
      this.#id = id;
      if (this.readyState !== 0) {
        await call("close/" + id);
        return this.#end(true);
      }
      this.protocol = protocol;
      this.readyState = 1;
      this.#emit(new Event("open"));
      while (this.readyState === 1) {
        const frame = await call("read/" + id);
        if (this.readyState !== 1) break;
        const kind = frame.headers.get("x-frame-kind");
        if (kind === "idle") continue;
        if (kind === "close") return this.#end(true);
        if (kind !== "text" && kind !== "binary") throw new Error("COMMUNITY_UNAVAILABLE");
        const data = kind === "text" ? await frame.text()
          : this.binaryType === "arraybuffer" ? await frame.arrayBuffer() : await frame.blob();
        this.#emit(new MessageEvent("message", { data, origin: location.origin }));
      }
    }
    send(data) {
      if (this.readyState === 0) throw new DOMException("Connecting", "InvalidStateError");
      if (this.readyState !== 1) return;
      const text = typeof data === "string";
      const size = text ? new TextEncoder().encode(data).byteLength : data.size ?? data.byteLength;
      if (!Number.isSafeInteger(size) || size < 0 || size > 1048576 || size + this.bufferedAmount > 4194304)
        return this.close();
      this.bufferedAmount += size;
      this.#queue = this.#queue.then(() => call((text ? "text/" : "binary/") + this.#id, data))
        .catch(() => this.#end(false)).finally(() => { this.bufferedAmount -= size; });
    }
    close() {
      if (this.readyState >= 2) return;
      this.readyState = 2;
      if (this.#id) this.#queue.then(() => call("close/" + this.#id)).then(
        () => this.#end(true), () => this.#end(false));
    }
  }
  for (const [key, value] of Object.entries({ CONNECTING: 0, OPEN: 1, CLOSING: 2, CLOSED: 3 })) {
    Object.defineProperty(CommunitySocket, key, { value });
    Object.defineProperty(CommunitySocket.prototype, key, { value });
  }
  Object.defineProperty(window, "WebSocket", { value: CommunitySocket, configurable: false, writable: false });
})();
