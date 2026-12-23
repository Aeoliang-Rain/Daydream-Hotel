import * as T from "three";
import { point, tau } from "./SkyKit";
import { whale } from "./SkyWhale";
import { world } from "./SkyWorld";

export type SkyPlayer = {
  play: (enabled: boolean) => void;
  theme: (night: boolean) => void;
  dispose: (retireCanvas?: boolean) => void;
  ready?: Promise<void>;
};
// Equally spaced time keys, every three seconds. The last segment rejoins the first
// with the same derivative. A separate target spline keeps the horizon level.
function dolly() {
  const path = (keys: [number, number, number][]) =>
    new T.CatmullRomCurve3(
      keys.map((k) => point(...k)),
      true,
      "catmullrom",
      0.42,
    );
  const position = path([
    [2, 4, 21.5],
    [0.5, 4.5, 20],
    [-3, 5.45, 18],
    [-6, 6.44, 17.6],
    [-2, 6.01, 18.92],
    [3.5, 4.75, 19.72],
    [5.2, 3.87, 18.3],
    [0.4, 3.66, 19.26],
    [-3.6, 4.28, 21.45],
    [-1.2, 4.17, 22.32],
  ]);
  const aim = path([
    [0, 4.91, -1],
    [0.37, 5.05, -1.42],
    [-1.18, 5.81, -1.2],
    [-1.39, 6.8, -1],
    [-1.76, 6.51, -1.28],
    [0.28, 4.63, -1.2],
    [0.61, 3.93, -1],
    [-0.48, 4.11, -1.2],
    [-0.12, 4.73, -1.03],
    [0.08, 4.86, -0.97],
  ]);
  const target = point(0, 0, 0);
  return (camera: T.PerspectiveCamera, u: number) => {
    position.getPoint(u, camera.position);
    aim.getPoint(u, target);
    camera.lookAt(target);
  };
}
function release(scene: T.Scene) {
  const materials = new Set<T.Material>();
  const geometries = new Set<T.BufferGeometry>();
  scene.traverse((obj) => {
    if (obj instanceof T.SkinnedMesh) obj.skeleton.dispose();
    if (obj instanceof T.InstancedMesh) obj.dispose();
    if (obj instanceof T.Mesh || obj instanceof T.Points) {
      geometries.add(obj.geometry);
      for (const paint of [obj.material].flat()) materials.add(paint);
    }
  });
  for (const geo of geometries) geo.dispose();
  for (const paint of materials) paint.dispose();
}
// The canvas is transparent over the bundled day/night gradient. The only input
// from the surrounding form is its occupied rectangle, never its fields.
export function sky(
  canvas: HTMLCanvasElement,
  initialNight: boolean,
  onLost: () => void,
  mobile?: WebGL2RenderingContext,
): SkyPlayer {
  let night = initialNight;
  const lite = !!mobile || canvas.clientWidth < 820 || navigator.hardwareConcurrency <= 4;
  const gl = new T.WebGLRenderer({
    canvas,
    ...(mobile && { context: mobile }),
    alpha: true,
    antialias: !lite,
    powerPreference: "low-power",
  });
  const scene = new T.Scene();
  const camera = new T.PerspectiveCamera(49, 1, 0.12, 140);
  const key = new T.DirectionalLight();
  key.position.set(-11.7, 20.5, 12.6);
  if (!lite) {
    key.castShadow = true;
    gl.shadowMap.enabled = true;
    gl.shadowMap.type = T.PCFShadowMap;
    key.shadow.mapSize.set(1024, 1024);
    Object.assign(key.shadow.camera, {
      left: -14,
      right: 14,
      top: 16,
      bottom: -12,
      near: 0.5,
      far: 56,
    });
    key.shadow.camera.updateProjectionMatrix();
    key.shadow.normalBias = 0.044;
    key.shadow.bias = -0.00034;
  }
  const rim = new T.DirectionalLight();
  const fill = new T.HemisphereLight();
  rim.position.set(8, 12, -11);
  const models = new T.Scene();
  scene.add(key, rim, fill, models);
  const fog = new T.Fog(night ? 0x394590 : 0xffe7dc, 18, night ? 61 : 55);
  scene.fog = fog;
  const move = dolly();
  function applyLights(isNight: boolean) {
    key.color.setHex(isNight ? 0xadceff : 0xffe7c4);
    key.intensity = isNight ? 2.25 : 2.91;
    rim.color.setHex(isNight ? 0xa889f7 : 0xfbd4a0);
    rim.intensity = isNight ? 2.9 : 2.42;
    fill.color.setHex(isNight ? 0xa4c6ff : 0xfffaff);
    fill.groundColor.setHex(isNight ? 0x714ab4 : 0xc0d0ee);
    fill.intensity = isNight ? 1.61 : 1.74;
    fog.color.setHex(isNight ? 0x394590 : 0xffe7dc);
    fog.far = isNight ? 61 : 55;
  }
  let whaleScene: ReturnType<typeof whale>;
  let worldScene: ReturnType<typeof world>;
  try {
    applyLights(night);
    whaleScene = whale(models, night, lite);
    worldScene = world(models, night, lite);
  } catch (error) {
    release(scene);
    key.shadow.dispose();
    gl.dispose();
    throw error;
  }
  const form = canvas.parentElement?.nextElementSibling;
  let phase = 0;
  let frame = 0;
  let themeFrame = 0;
  let prev = 0;
  let due = 0;
  let slow = 0;
  let playing = false;
  let closed = false;
  let quality = 1;
  const pose = () => {
    move(camera, phase / 30);
    const a = (phase * tau) / 30;
    worldScene.animate(a);
    whaleScene.swim(a);
  };
  let ready: Promise<void> | undefined;
  if (typeof gl.compileAsync === "function") {
    pose();
    ready = gl.compileAsync(scene, camera).then(
      () => {},
      () => {},
    );
  }
  function paint() {
    try {
      pose();
      gl.render(scene, camera);
    } catch {
      onLost();
    }
  }
  // Off-axis projection centers the composition in the available space beside
  // or above the entry card without stretching the model or tilting the horizon.
  function size() {
    if (closed || document.hidden) return;
    const width = canvas.clientWidth;
    const height = canvas.clientHeight;
    if (!width || !height) return;
    const card = form?.getBoundingClientRect();
    const above = !!card && card.left < (width - card.width) * 0.68;
    const span = above ? width : Math.max(200, card?.left ?? width);
    const headroom = above ? Math.max(138, Math.min(height, card?.top ?? height)) : height;
    const safeHeight = Math.min(headroom, span * 1.08);
    const cx = span * 0.5;
    const cy = headroom * 0.51;
    camera.setViewOffset(span, safeHeight, span * 0.5 - cx, safeHeight * 0.5 - cy, width, height);
    const budget = mobile ? 360000 : lite ? 600000 : 1850000;
    const ratio =
      Math.min(devicePixelRatio, lite ? 1 : 1.5, Math.sqrt(budget / (width * height))) * quality;
    if (canvas.width !== Math.floor(width * ratio) || canvas.height !== Math.floor(height * ratio))
      gl.setDrawingBufferSize(width, height, ratio);
    if (!playing) paint();
  }
  const resizer = new ResizeObserver(size);
  function draw(ms: number) {
    frame = 0;
    if (!playing || closed || document.hidden) return;
    frame = requestAnimationFrame(draw);
    const dt = ms - prev;
    const editing = document.activeElement?.matches("input,textarea,select,[contenteditable=true]");
    const fps = mobile || lite ? 30 : 60;
    // Track deadlines rather than repeatedly rounding a frame period to
    // an integer number of refreshes. At 165 Hz, 60 fps needs a mix of two
    // and three refreshes. Discard debt after a long stall.
    const interval = 1000 / fps;
    if (ms + 0.75 < due) return;
    due = (ms - due >= interval ? ms : due) + interval;
    // Lower resolution for sustained load rather than skipping across camera keys.
    if (prev && dt > 1200 / fps) slow += 3;
    else slow = Math.max(0, slow - 1);
    if (slow >= (mobile ? 6 : 20) && quality > 0.65) {
      quality *= 0.8;
      slow = 0;
      size();
    }
    if (prev) phase = (phase + Math.min(dt, 100) * 0.001 * (editing ? 0.25 : 1)) % 30;
    prev = ms;
    paint();
  }
  function schedule() {
    if (frame) cancelAnimationFrame(frame);
    frame = 0;
    prev = 0;
    due = 0;
    if (!document.hidden && !closed) {
      size();
      if (playing) frame = requestAnimationFrame(draw);
    }
  }
  function lost(e: Event) {
    e.preventDefault();
    onLost();
  }
  canvas.addEventListener("webglcontextlost", lost);
  document.addEventListener("visibilitychange", schedule);
  resizer.observe(canvas);
  if (form) resizer.observe(form);
  return {
    ready,
    play(enabled) {
      if (closed || enabled === playing) return;
      playing = enabled;
      if (playing && themeFrame) {
        cancelAnimationFrame(themeFrame);
        themeFrame = 0;
      }
      schedule();
    },
    theme(next) {
      if (closed || night === next) return;
      // Update lights, fog, material uniforms, and sun/moon visibility in-place
      // without tearing down or rebuilding any scene geometry.
      night = next;
      applyLights(night);
      whaleScene.theme(night);
      worldScene.theme(night);
      if (!document.hidden && !playing && !themeFrame) {
        themeFrame = requestAnimationFrame(() => {
          themeFrame = 0;
          if (!closed && !document.hidden && !playing) paint();
        });
      }
    },
    dispose(retireCanvas = false) {
      if (closed) return;
      closed = true;
      cancelAnimationFrame(frame);
      cancelAnimationFrame(themeFrame);
      themeFrame = 0;
      resizer.disconnect();
      document.removeEventListener("visibilitychange", schedule);
      canvas.removeEventListener("webglcontextlost", lost);
      release(scene);
      key.shadow.dispose();
      gl.dispose();
      if (retireCanvas && !gl.getContext().isContextLost()) gl.forceContextLoss();
    },
  };
}
