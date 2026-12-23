import { FluentProvider, webDarkTheme, webLightTheme } from "@fluentui/react-components";
import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import theme from "./art/fluent-v9.json";
import { attachCanvas } from "./lab";

const lightTheme = { ...webLightTheme, ...theme.day };
const darkTheme = { ...webDarkTheme, ...theme.night };

function Lab() {
  const [night, setNight] = useState(
    () => typeof matchMedia === "function" && matchMedia("(prefers-color-scheme: dark)").matches,
  );
  useEffect(() => {
    document.body.dataset.tone = night ? "night" : "day";
  }, [night]);
  useEffect(() => {
    if (typeof matchMedia !== "function") return;
    const query = matchMedia("(prefers-color-scheme: dark)");
    const sync = (event?: MediaQueryListEvent) => setNight(event ? event.matches : query.matches);
    sync();
    query.addEventListener("change", sync);
    return () => query.removeEventListener("change", sync);
  }, []);
  useEffect(() => attachCanvas(), []);
  return (
    <FluentProvider
      className="preview"
      data-tone={night ? "night" : "day"}
      theme={night ? darkTheme : lightTheme}
    >
      <header>
        <strong>白日梦酒店 · 多端调试</strong>
        <label>
          酒店布局
          <select id="layout">
            <option value="">自动</option>
            <option value="phone">手机</option>
            <option value="tablet">平板</option>
            <option value="desktop">桌面</option>
          </select>
        </label>
        <label>
          梦境布局
          <select id="content">
            <option value="">跟随容器</option>
            <option value="phone">手机</option>
            <option value="tablet">平板</option>
            <option value="desktop">桌面</option>
          </select>
        </label>
        <label>
          输入
          <select id="input">
            <option value="">自动</option>
            <option value="touch">触摸</option>
            <option value="pointer">键鼠</option>
            <option value="pen">触控笔</option>
            <option value="mixed">混合</option>
          </select>
        </label>
        <label>
          密度
          <select id="density">
            <option value="">自动</option>
            <option value="compact">紧凑</option>
            <option value="touch">触摸</option>
          </select>
        </label>
        <label>
          宿主
          <select id="mode">
            <option value="">自动</option>
            <option value="split">分栏</option>
            <option value="fullscreen">全屏</option>
            <option value="window">独立窗口模拟</option>
          </select>
        </label>
        <label>
          安全区
          <select id="insets">
            <option value="">自动</option>
            <option value="notch">顶部与手势区</option>
          </select>
        </label>
        <label>
          宽<input type="number" min="320" max="3840" id="width" />
        </label>
        <label>
          高<input type="number" min="320" max="3840" id="height" />
        </label>
        <button id="rotate" type="button">
          调换宽高
        </button>
        <button id="actual" type="button" aria-pressed="false">
          原始大小
        </button>
        <button id="reset" type="button">
          恢复自动
        </button>
        <a href="/" target="_blank" rel="noreferrer noopener">
          打开实际应用
        </a>
        <output />
        <details>
          <summary>环境快照</summary>
          <p>
            以画布内正在显示的梦境为准。模拟只调整布局与交互，平台能力、权限和限额仍由实际宿主决定。
          </p>
          <div className="observed">
            <section>
              <strong>真实宿主</strong>
              <pre id="actualEnvironment" />
            </section>
            <section>
              <strong>生效环境</strong>
              <pre id="effectiveEnvironment" />
            </section>
          </div>
        </details>
      </header>
      <main>
        <div>
          <iframe src="/" title="实际客户端" />
        </div>
      </main>
    </FluentProvider>
  );
}
createRoot(document.getElementById("preview")!).render(<Lab />);
