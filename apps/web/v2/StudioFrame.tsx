import { Button, Field, Input, Select, Switch } from "@fluentui/react-components";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type {
  Input as Control,
  Environment,
  Program,
  Rect,
  Snapshot,
  ViewModel,
} from "../../../platform/sdk/src/index";
import { surfaceFailures } from "../../../platform/sdk/src/windows";
import { layoutFor } from "./EnvironmentPreview";
import { labels } from "./ShelfCompatibility";
import { type EventLog, type Options, StudioSession, explain, isolated } from "./StudioSession";
import { environment } from "./environment";
const sizes = [240, 320, 390, 480, 540, 720, 740, 840, 940, 1024, 1280, 1440];
const choices = {
  platform: { windows: "Windows", android: "Android", web: "Web" },
  device: { desktop: "桌面", tablet: "平板", phone: "手机" },
  layout: { auto: "跟随容器", phone: "手机", tablet: "平板", desktop: "桌面" },
  insets: { auto: "跟随设备", flat: "无额外边距", notch: "顶部与手势区" },
  mode: { split: "分栏", fullscreen: "全屏", window: "独立窗口" },
  input: { pointer: "键鼠", touch: "触摸", pen: "触控笔", mixed: "混合输入" },
  density: { compact: "紧凑", touch: "舒适" },
};
const fields = {
  platform: "宿主",
  device: "设备",
  mode: "窗口模式",
  layout: "梦境布局",
  insets: "安全区",
  input: "输入",
  density: "密度",
};
const reasons: Record<string, string> = {
  PLATFORM: "平台",
  DEVICE: "设备",
  MODE: "窗口模式",
  ORIENTATION: "方向",
  INPUT: "输入方式",
  SIZE: "可用尺寸",
};
type Form = { [K in keyof typeof choices]: keyof (typeof choices)[K] };
const presets = { desktop: [840, 540], tablet: [720, 940], phone: [390, 740] } as const;
type Render = (op?: "init" | { id: string; input: string }) => Promise<void>;
export function StudioFrame({ program }: { program: Program }) {
  const [source, choose] = useState(program.defaultFrontend!);
  const [test, reset] = useState(isolated);
  const [running, start] = useState(true);
  const [config, select] = useState<Form>({
    platform: "windows",
    device: "desktop",
    mode: "split",
    layout: "auto",
    insets: "auto",
    input: "pointer",
    density: "compact",
  });
  const [width, size] = useState(840);
  const [height, tall] = useState(540);
  const [options, update] = useState<Options>({
    offline: false,
    deny: false,
    mib: 16,
    timeout: 2000,
  });
  const [visible, toggle] = useState(false);
  const [model, show] = useState<ViewModel>();
  const [failure, fail] = useState("");
  const [events, record] = useState<EventLog[]>([]);
  const [busy, wait] = useState(false);
  const [actual, observe] = useState<Environment>();
  const canvas = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const render = useRef<Render | undefined>(undefined);
  const frame = useRef<{ env: Snapshot; options: Options; blocked: boolean } | undefined>(
    undefined,
  );
  const shape = config.device;
  const notch = config.insets === "notch";
  const gesture = notch || (config.insets === "auto" && shape === "phone");
  const [capsule, measure] = useState<Rect | null>(null);
  useLayoutEffect(() => {
    const area = canvas.current;
    const control = area?.querySelector<HTMLElement>(".studioCapsule");
    if (!area || !control) return;
    void width;
    void height;
    void notch;
    void config.density;
    function sync() {
      const host = area!.getBoundingClientRect();
      const b = control!.getBoundingClientRect();
      const rect = {
        x: Math.round(b.x - host.x),
        y: Math.round(b.y - host.y),
        width: Math.round(b.width),
        height: Math.round(b.height),
      };
      measure((prev) =>
        prev && Object.entries(rect).every(([k, v]) => prev[k as keyof Rect] === v) ? prev : rect,
      );
    }
    sync();
    const ro = new ResizeObserver(sync);
    ro.observe(area);
    ro.observe(control);
    return () => ro.disconnect();
  }, [width, height, notch, config.density]);
  const effective: Environment = {
    device: config.device,
    mode: config.mode,
    density: config.density,
    platform: config.platform,
    layout: config.layout === "auto" ? layoutFor(width) : config.layout,
    input: config.input === "mixed" ? ["pointer", "touch", "pen"] : [config.input as Control],
    width,
    height,
    orientation: width > height ? "landscape" : "portrait",
    safeArea: { top: notch ? 36 : 0, left: 0, bottom: gesture ? 20 : 0, right: 0 },
    capsule,
    visible: running && !!actual?.visible,
    stage: "simulation",
    deviceOnline: !options.offline,
    hotelReachable: !options.offline,
  };
  const restrictions = surfaceFailures(program.requirements, effective);
  if (options.mib < program.requirements.memoryMiB) restrictions.push("MEMORY");
  const blocked = restrictions.length > 0;
  const geometry = JSON.stringify(effective);
  useEffect(() => {
    if (!canvas.current) return;
    const host = canvas.current.closest<HTMLElement>(".creator") ?? canvas.current;
    return environment(host).listen((e) => observe(e.actualEnvironment));
  }, []);
  useEffect(() => {
    if (!actual) return;
    frame.current = {
      env: { actualEnvironment: actual, effectiveEnvironment: JSON.parse(geometry) },
      options,
      blocked,
    };
    void render.current?.();
  }, [actual, geometry, options, blocked]);
  const ready = !!actual;
  useEffect(() => {
    show(undefined);
    fail("");
    wait(false);
    if (!running || !ready) return;
    let live = true;
    let active = false;
    let dirty = false;
    let init = true;
    const add = (e: EventLog) => {
      if (live) record((list) => [e, ...list].slice(0, 25));
    };
    const session = new StudioSession(program, source, test, add);
    const draw: Render = async (command) => {
      const state = frame.current;
      if (!live || !state || state.blocked) return;
      if (active) {
        if (!command) dirty = true;
        return;
      }
      active = true;
      wait(true);
      try {
        const next = await session.render(state.env, state.options, init ? "init" : command);
        if (!live) return;
        init = false;
        show(next);
        fail("");
      } catch (e) {
        if (!live) return;
        fail(explain(e));
        if (init) {
          session.close();
          live = false;
          wait(false);
        }
      } finally {
        active = false;
        if (live) wait(false);
        if (live && dirty) {
          dirty = false;
          void draw();
        }
      }
    };
    render.current = draw;
    void draw();
    return () => {
      live = false;
      render.current = undefined;
      session.close();
    };
  }, [source, test, program, running, ready]);
  function restart() {
    record([]);
    reset(isolated());
    start(true);
  }
  const replace = <K extends keyof Form>(k: K, v: Form[K]) => {
    if (k === "device") {
      const [w, h] = presets[v as Form["device"]];
      size(w);
      tall(h);
      select({ ...config, device: v as Form["device"], mode: w > h ? "split" : "fullscreen" });
      return;
    }
    select({ ...config, [k]: v });
  };
  const failed = restrictions.map((k) => (k === "MEMORY" ? "内存" : (reasons[k] ?? k)));
  return (
    <div className="stack">
      <div className="row">
        <Field label="前端入口">
          <Select value={source} disabled={busy} onChange={(_, v) => choose(v.value)}>
            {Object.entries(program.layers)
              .filter(([, l]) => l.role === "frontend")
              .map(([k, l]) => (
                <option key={k} value={k}>
                  {l.label || k} · {l.version}
                </option>
              ))}
          </Select>
        </Field>
        <Button
          onClick={() => {
            start(!running);
            if (running)
              record((list) =>
                [{ stage: "运行器", ms: 0, status: busy ? "已取消" : "已暂停" }, ...list].slice(
                  0,
                  25,
                ),
              );
          }}
        >
          {running ? (busy ? "取消运行" : "暂停运行") : "恢复运行"}
        </Button>
        <Button onClick={restart}>清除测试数据并重启</Button>
      </div>
      <div className="creatorFields studioControls">
        {(Object.keys(choices) as (keyof Form)[]).map((k) => (
          <Field key={k} label={fields[k]}>
            <Select value={config[k]} onChange={(_, v) => replace(k, v.value as Form[typeof k])}>
              {Object.entries(choices[k]).map(([x, label]) => (
                <option key={x} value={x}>
                  {label}
                </option>
              ))}
            </Select>
          </Field>
        ))}
        <Field label="宽度">
          <Select value={String(width)} onChange={(_, v) => size(Number(v.value))}>
            {sizes.map((value) => (
              <option key={value} value={value}>
                {value} px
              </option>
            ))}
          </Select>
        </Field>
        <Field label="高度">
          <Select value={String(height)} onChange={(_, v) => tall(Number(v.value))}>
            {sizes.map((value) => (
              <option key={value} value={value}>
                {value} px
              </option>
            ))}
          </Select>
        </Field>
        <Field label="内存预算">
          <Select
            value={String(options.mib)}
            onChange={(_, v) => update({ ...options, mib: Number(v.value) })}
          >
            {[1, 2, 4, 8, 16, 32, 64, 128, 256].map((v) => (
              <option key={v} value={v}>
                {v} MiB
              </option>
            ))}
          </Select>
        </Field>
      </div>
      <div className="row">
        <Button
          onClick={() => {
            size(height);
            tall(width);
          }}
        >
          交换宽高
        </Button>
        <Button
          onClick={() => {
            if (!actual) return;
            const [w, h] = presets[actual.device];
            size(w);
            tall(h);
            select({
              device: actual.device,
              platform: actual.platform,
              mode: actual.device === "phone" ? "fullscreen" : actual.mode,
              layout: "auto",
              input: actual.input.length > 1 ? "mixed" : (actual.input[0] ?? "pointer"),
              density: actual.density,
              insets: "auto",
            });
          }}
          disabled={!actual}
        >
          恢复设备预设
        </Button>
        <Switch
          checked={options.deny}
          onChange={(_, v) => update({ ...options, deny: v.checked })}
          label="模拟拒绝权限"
        />
        <Switch
          checked={options.offline}
          onChange={(_, v) => update({ ...options, offline: v.checked })}
          label="模拟离线"
        />
        <Button aria-expanded={visible} onClick={() => toggle(!visible)}>
          环境详情
        </Button>
      </div>
      {actual && (
        <small>
          实际 · {labels([actual.platform, actual.device])}　模拟 ·{" "}
          {labels([effective.platform, effective.device, effective.mode])} · {width} × {height} ·
          测试会话 {test.session.slice(0, 8)}
        </small>
      )}
      {visible && (
        <div className="creatorFields">
          {[
            ["真实宿主", actual],
            ["生效环境", effective],
          ].map(([key, v]) => (
            <div key={String(key)}>
              <strong>{String(key)}</strong>
              <pre>{JSON.stringify(v, null, 2)}</pre>
            </div>
          ))}
        </div>
      )}
      {blocked && <output>不满足运行条件 · {failed.join("、")}。可调整模拟选项后继续。</output>}
      {failure && <output>{failure} 可修正设置后重启。</output>}
      <div className="studioScroll" aria-label="模拟画布">
        <div
          ref={canvas}
          className="studioCanvas"
          data-type={config.density}
          data-width={width}
          data-height={height}
          data-mode={config.mode}
          data-notch={notch}
          data-gesture={gesture}
        >
          <Button className="studioCapsule" disabled={!running} onClick={() => start(false)}>
            退出
          </Button>
          <div className="studioBody">
            {running && blocked && <p>等待调整环境。</p>}
            {!running ? (
              <p>已暂停调试。</p>
            ) : model ? (
              <div key={source} className="stack" hidden={blocked} aria-busy={busy}>
                <h2>{model.title}</h2>
                <p>{model.text}</p>
                {model.input && (
                  <Field label={model.input.label}>
                    <Input
                      ref={input}
                      key={model.input.revision}
                      readOnly={busy}
                      maxLength={model.input.limit}
                      autoComplete="off"
                    />
                  </Field>
                )}
                <div className="row">
                  {model.actions.map((a) => (
                    <Button
                      key={a.id}
                      disabled={busy}
                      onClick={() =>
                        void render.current?.({ id: a.id, input: input.current?.value ?? "" })
                      }
                    >
                      {a.label}
                    </Button>
                  ))}
                </div>
              </div>
            ) : busy ? (
              <p>正在启动调试…</p>
            ) : null}
          </div>
        </div>
      </div>
      <div className="row">
        <h2>调试事件</h2>
        <Button appearance="subtle" onClick={() => record([])}>
          清空记录
        </Button>
      </div>
      <small>
        最近 25 个阶段。只记录动作、耗时和结果。权限与内存为模拟值，WASM 实际运行上限为 16 MiB。
      </small>
      <ol className="studioEvents">
        {events.map((e, i) => (
          <li key={`${i}-${e.stage}`}>
            <span>{e.stage}</span>
            <small>{e.ms} ms</small>
            <span>{e.status}</span>
          </li>
        ))}
      </ol>
    </div>
  );
}
