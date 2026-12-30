// Load only the shipped, origin-bound extension in a disposable Firefox profile.
// Use Marionette for tabs in extension-created contextual identities.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdirSync, writeFileSync } from "node:fs";
import net from "node:net";
import { join, resolve } from "node:path";
import { assemble } from "../web-container/build.mjs";

export async function withContainer({ root, origin, firefox, timeout = 75000 }, drive) {
  const profile = join(root, "profile");
  const addon = join(root, "addon");
  const manifest = await assemble(origin, addon);
  mkdirSync(profile, { recursive: true });
  const listen = net.createServer().listen(0, "127.0.0.1");
  await once(listen, "listening");
  const port = listen.address().port;
  listen.close();
  const prefs = {
    "marionette.port": port,
    "privacy.userContext.enabled": true,
    "privacy.userContext.ui.enabled": true,
    "browser.shell.checkDefaultBrowser": false,
    "extensions.update.enabled": false,
    "network.captive-portal-service.enabled": false,
    "network.connectivity-service.enabled": false,
    "network.trr.mode": 5,
    "datareporting.policy.dataSubmissionEnabled": false,
    "toolkit.telemetry.enabled": false,
    "browser.newtabpage.enabled": false,
    // Keep this temporary profile's HTTP(S) requests on loopback.
    "network.proxy.type": 1,
    "network.proxy.http": "127.0.0.1",
    "network.proxy.http_port": 1,
    "network.proxy.ssl": "127.0.0.1",
    "network.proxy.ssl_port": 1,
    "network.proxy.no_proxies_on": "127.0.0.1",
    "browser.search.update": false,
    "app.update.enabled": false,
    "extensions.systemAddon.update.enabled": false,
    "browser.safebrowsing.downloads.enabled": false,
    "browser.startup.homepage": "about:blank",
    "browser.startup.page": 0,
  };
  writeFileSync(
    join(profile, "user.js"),
    Object.entries(prefs)
      .map(([k, v]) => `user_pref(${JSON.stringify(k)},${JSON.stringify(v)});`)
      .join("\n"),
  );
  const proc = spawn(
    firefox,
    ["-profile", profile, "-headless", "-no-remote", "-marionette", "about:blank"],
    {
      windowsHide: true,
      cwd: root,
      env: { ...process.env, MOZ_MARIONETTE: "1", MOZ_REMOTE_SETTINGS_DISABLED: "1" },
      stdio: "ignore",
    },
  );
  const watchdog = setTimeout(() => proc.kill(), timeout);
  const attempts = timeout > 75000 ? 160 : 60;
  try {
    let sock;
    for (let idx = 0; idx < attempts; idx++) {
      sock = net.createConnection(port, "127.0.0.1");
      try {
        await once(sock, "connect");
        break;
      } catch (e) {
        if (proc.exitCode !== null) throw Error("Firefox stopped during startup");
        if (idx === attempts - 1) throw e;
        await new Promise((r) => setTimeout(r, 250));
      }
    }
    sock.setTimeout(30000);
    sock.on("timeout", () => sock.destroy());
    const reader = sock[Symbol.asyncIterator]();

    let data = Buffer.alloc(0);
    async function read() {
      while (true) {
        const i = data.indexOf(58);
        if (i > 0) {
          const n = Number(data.slice(0, i).toString());
          if (data.length >= i + 1 + n) {
            const payload = JSON.parse(data.slice(i + 1, i + 1 + n).toString());
            data = data.slice(i + 1 + n);
            return payload;
          }
        }
        const { value, done } = await reader.next();
        if (done) throw Error("Firefox closed the test session");
        data = Buffer.concat([data, value]);
      }
    }
    async function send(id, cmd, input) {
      const packet = Buffer.from(JSON.stringify([0, id, cmd, input]));
      sock.write(`${String(packet.length)}:`);
      sock.write(packet);
      const result = await read();
      if (result[2]) throw Error(JSON.stringify(result[2]));
      return result[3];
    }
    assert.equal((await read()).marionetteProtocol, 3);
    const session = await send(1, "WebDriver:NewSession", { acceptInsecureCerts: true });
    assert.equal(resolve(session.capabilities["moz:profile"]), resolve(profile));
    assert.equal(
      (await send(2, "Addon:Install", { path: addon, temporary: true })).value,
      manifest.browser_specific_settings.gecko.id,
    );
    await new Promise((r) => setTimeout(r, 650));
    sock.unref();
    let num = 2;
    const api = async (cmd, obj = {}) => {
      const v = await send(++num, `WebDriver:${cmd}`, obj);
      return v?.value ?? v;
    };
    const pause = (ms) => new Promise((r) => setTimeout(r, ms));
    const main = await api("GetWindowHandle");

    const click = async (selector) => {
      const elem = await api("FindElement", { using: "css selector", value: selector });
      await api("ElementClick", { id: Object.values(elem)[0] });
    };
    const switchTo = async (target) => {
      for (let k = 0; k < (timeout > 75000 ? 90 : 30); k++) {
        for (const handle of await api("GetWindowHandles")) {
          try {
            await api("SwitchToWindow", { handle });
            const url = await api("GetCurrentURL");
            if (url.includes(target)) return handle;
          } catch {}
        }
        await pause(120);
      }
      await api("SwitchToWindow", { handle: main });
      throw Error(`No isolated window for ${target}`);
    };

    await drive({ api, main, click, pause, switchTo });
    await send(++num, "Marionette:Quit", { flags: ["eForceQuit"] }).catch(() => {});
  } finally {
    clearTimeout(watchdog);
    if (proc.exitCode === null && proc.signalCode === null) {
      const finished = once(proc, "exit");
      proc.kill();
      await finished;
    }
  }
}
