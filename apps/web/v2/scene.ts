import * as T from "three";
import { RoundedBoxGeometry } from "three/examples/jsm/geometries/RoundedBoxGeometry.js";

const tau = Math.PI * 2;
const { sin, cos } = Math;
// Right-handed, metres. The rail and train use the same closed spline.
export function sky(canvas: HTMLCanvasElement, night: boolean, onLost: () => void) {
  const low = innerWidth < 820 || navigator.hardwareConcurrency <= 4;
  const gl = new T.WebGLRenderer({
    canvas,
    antialias: !low,
    alpha: true,
    powerPreference: "low-power",
  });
  gl.setPixelRatio(Math.min(devicePixelRatio, low ? 1 : 1.6));
  const scene = new T.Scene();
  const camera = new T.PerspectiveCamera(43, 1, 0.1, 180);
  scene.fog = new T.FogExp2(night ? 0x333466 : 0xfee7db, night ? 0.021 : 0.026);
  const light = new T.DirectionalLight(night ? 0xb3d7ff : 0xffebcb, night ? 2.5 : 3.3);
  light.position.set(-12, 19, 15);
  scene.add(
    light,
    new T.HemisphereLight(
      night ? 0xa4c6ff : 0xfffaff,
      night ? 0x65459f : 0xa4b9ee,
      night ? 1.25 : 2,
    ),
  );
  let seed = 123;
  function rand() {
    seed = (seed * 16807) % 2147483647;
    return seed / 2147483647;
  }
  const pearl = night ? 0x46508a : 0xfff4de;
  const glass = night ? 0x283973 : 0x86acdf;
  const metal = night ? 0x9880bd : 0xe9a964;
  const mat = (color: number, glow = 0) => {
    const m = new T.MeshStandardMaterial({
      roughness: 0.44,
      metalness: 0.16,
      emissive: color,
      emissiveIntensity: glow,
    });
    m.color.setHex(color);
    return m;
  };
  const sand = mat(pearl);
  const gold = mat(metal);
  const blue = mat(glass);
  const warm = mat(0xffc176, night ? 1.35 : 0.28);
  function part(
    parent: T.Object3D,
    geo: T.BufferGeometry,
    m: T.Material,
    x: number,
    y: number,
    z: number,
  ) {
    const mesh = new T.Mesh(geo, m);
    mesh.position.set(x, y, z);
    parent.add(mesh);
    return mesh;
  }
  function box(
    parent: T.Object3D,
    m: T.Material,
    w: number,
    h: number,
    d: number,
    x: number,
    y: number,
    z: number,
  ) {
    return part(parent, new T.BoxGeometry(w, h, d), m, x, y, z);
  }
  const smallSphere = new T.SphereGeometry(1, 20, 14);
  function ell(
    parent: T.Object3D,
    m: T.Material,
    x: number,
    y: number,
    z: number,
    w: number,
    h: number,
    d: number,
  ) {
    const mesh = part(parent, smallSphere, m, x, y, z);
    mesh.scale.set(w, h, d);
    return mesh;
  }
  // Stepped spires, lit galleries and arched observation decks.
  const hotel = new T.Group();
  hotel.position.set(-5, -3, -6);
  scene.add(hotel);
  for (const [x, h, r, z] of [
    [0, 10, 2.1, 0],
    [-3, 7.3, 1.35, 1],
    [3.3, 6, 1.65, 0],
    [0.5, 4, 2.8, 2],
    [-5.2, 4, 1.25, 0],
  ] as const) {
    const drum = (a: number, b: number, l: number, y: number, m: T.Material) =>
      part(hotel, new T.CylinderGeometry(a, b, l, 16), m, x, y, z);
    drum(r, r + 0.4, h, h / 2, sand);
    for (let y = 1; y < h - 0.5; y += 1.24) {
      drum(r + 0.18, r + 0.19, 0.9, y, blue);
      drum(r + 0.25, r + 0.25, 0.12, y + 0.45, gold);
    }
    drum(r + 0.26, r + 0.26, 0.3, h, sand);
    drum(0.04, r + 0.36, r * 1.42, h + r * 0.71, blue);
    drum(0.035, 0.06, 1.45, h + r * 1.42 + 0.6, gold);
    ell(hotel, warm, x, h + r * 1.42 + 1.31, z, 0.14, 0.14, 0.14);
    for (let i = 0; i < 16; i++) {
      const a = (i * tau) / 16;
      const p = box(
        hotel,
        gold,
        0.09,
        h,
        0.08,
        x + sin(a) * (r + 0.2),
        h / 2,
        z + cos(a) * (r + 0.2),
      );
      p.rotation.y = a;
    }
  }
  const haze = mat(night ? 0x505286 : 0xfff9f5);
  for (let i = 0; i < (low ? 31 : 66); i++) {
    const a = rand() * tau;
    const r = rand() * 20 + 7;
    ell(
      scene,
      haze,
      cos(a) * r,
      rand() * 2.8 - 5.5,
      -8 + sin(a) * r,
      rand() * 5 + 2,
      rand() * 1.5 + 0.8,
      rand() * 3 + 2,
    );
  }
  const rail = new T.CatmullRomCurve3(
    Array.from(
      { length: 16 },
      (_, i) =>
        new T.Vector3(
          -2 + 23 * cos((tau * i) / 16),
          -0.65 + 1.3 * sin((2 * tau * i) / 16),
          -7 + 14 * sin((tau * i) / 16),
        ),
    ),
    true,
  );
  rail.arcLengthDivisions = 720;
  const length = rail.getLength();
  for (const dy of [-0.35, -0.05]) {
    const track = part(
      scene,
      new T.TubeGeometry(rail, 220, dy < -0.2 ? 0.35 : 0.18, 8, true),
      dy < -0.2 ? blue : gold,
      0,
      dy,
      0,
    );
    track.scale.y = 0.98;
  }
  for (let i = 0; i < 32; i++) {
    const p = rail.getPointAt(i / 32);
    box(scene, blue, 0.42, 10, 0.42, p.x, p.y - 5.3, p.z);
  }
  const cars = Array.from({ length: 6 }, (_, i) => {
    const g = new T.Group();
    scene.add(g);
    part(g, new RoundedBoxGeometry(2.85, 0.96, 1, 3, i === 0 ? 0.44 : 0.19), sand, 0, 0.57, 0);
    for (const z of [-0.495, 0.495]) {
      box(g, gold, 2.58, 0.09, 0.02, 0, 0.34, z);
      for (let j = -2; j <= 2; j++)
        box(g, night ? warm : blue, 0.34, 0.29, 0.04, j * 0.43, 0.69, z);
    }
    if (!i) ell(g, warm, 1.38, 0.5, 0, 0.095, 0.13, 0.23);
    return g;
  });
  // Anatomical cross sections from muzzle to peduncle; four linked caudal joints.
  const whale = new T.Group();
  scene.add(whale);
  const skin = mat(night ? 0x82abfe : 0x4975d7, 0.13);
  const belly = mat(0xe3f7ff, 0.28);
  const rings = [
    [3, 0],
    [2.85, 0.56],
    [2.4, 0.98],
    [1.6, 1.18],
    [0.5, 1.09],
    [-0.6, 0.86],
    [-1.5, 0.54],
    [-2.2, 0.32],
    [-2.8, 0.21],
    [-3.3, 0.13],
  ];
  const shape = new T.LatheGeometry(
    rings.map(([x, y]) => new T.Vector2(y, x)),
    36,
  );
  shape.rotateZ(-Math.PI / 2);
  shape.scale(1, 0.9, 1);
  const bones = [new T.Bone(), new T.Bone(), new T.Bone(), new T.Bone()];
  bones.slice(1).forEach((b, i) => {
    b.position.x = -1;
    bones[i]!.add(b);
  });
  const bind: number[] = [];
  const weights: number[] = [];

  const positions = shape.getAttribute("position");
  for (let i = 0; i < positions.count; i++) {
    const f = Math.max(0, Math.min(2.999, -positions.getX(i)));
    const j = Math.floor(f);
    bind.push(j, j + 1, 0, 0);
    weights.push(1 - f + j, f - j, 0, 0);
  }
  shape.setAttribute("skinIndex", new T.Uint16BufferAttribute(bind, 4));
  shape.setAttribute("skinWeight", new T.Float32BufferAttribute(weights, 4));
  // Separate ventral and dorsal arcs in the lathe's indexed triangle strip.
  const arc = (rings.length - 1) * 6;
  shape.addGroup(0, arc * 2, 0);
  shape.addGroup(arc * 2, arc * 14, 1);
  shape.addGroup(arc * 16, arc * 20, 0);
  skin.side = belly.side = T.DoubleSide;
  const body = new T.SkinnedMesh(shape, [skin, belly]);
  body.add(bones[0]!);
  body.bind(new T.Skeleton(bones));
  whale.add(body);
  const fins: T.Mesh[] = [];
  for (const s of [-1, 1]) {
    ell(whale, mat(0x122248), 1.96, 0.05, 0.98 * s, 0.12, 0.12, 0.07);
    ell(whale, warm, 2, 0.095, 1.04 * s, 0.035, 0.035, 0.032);
    const fin = ell(whale, skin, 0.25, -0.36, 1.27 * s, 1.14, 0.14, 0.45);
    fin.rotation.y = 0.55 * s;
    fins.push(fin);
    ell(bones[3]!, skin, -0.5, 0, 0.65 * s, 0.46, 0.1, 0.98).rotation.y = -0.52 * s;
    for (let i = 0; i < 6; i++)
      ell(
        whale,
        warm,
        1.22 - i * 0.36,
        0.32 + sin(i) * 0.07,
        (1.09 - i * 0.055) * s,
        0.042,
        0.046,
        0.045,
      );
  }
  const orbit = new T.Group();
  whale.add(orbit);
  orbit.rotation.x = 0.37;
  orbit.rotation.z = 0.14;
  part(orbit, new T.TorusGeometry(2.24, 0.014, 5, 84), warm, 0, 0, 0).rotation.x = Math.PI / 2;
  ell(orbit, warm, 0, 0, 2.24, 0.105, 0.105, 0.105);
  const stars = new T.BufferGeometry();
  stars.setAttribute(
    "position",
    new T.Float32BufferAttribute(
      Array.from({ length: low ? 180 : 660 }, (_, i) =>
        i % 3 === 0 ? rand() * 55 - 28 : i % 3 === 1 ? rand() * 22 : rand() * 22 - 20,
      ),
      3,
    ),
  );
  const dots = new T.Points(stars, new T.PointsMaterial({ size: night ? 0.08 : 0.1 }));
  dots.material.color.setHex(night ? 0xffdc99 : 0xffffff);
  scene.add(dots);
  const size = () => {
    camera.aspect = canvas.clientWidth / Math.max(1, canvas.clientHeight);
    camera.updateProjectionMatrix();
    gl.setSize(canvas.clientWidth, canvas.clientHeight, false);
  };
  const resizer = new ResizeObserver(size);
  resizer.observe(canvas);
  size();
  let frame = 0;
  let t = 0;
  let prev = 0;
  function draw(ms: number) {
    frame = requestAnimationFrame(draw);
    if (document.hidden || ms - prev < (low ? 31 : 15)) return;
    t +=
      Math.min(0.07, (ms - prev) / 1000) *
      (document.activeElement?.matches("input,textarea") ? 0.3 : 1);
    prev = ms;
    const a = (t * tau) / 30;
    const p = a - 0.38;
    whale.position.set(-4.5 + 4.6 * sin(p), 9.15 + sin(a * 2), -2 + 4.1 * cos(p));
    whale.rotation.set(
      0.15 * sin(p),
      Math.atan2(4.1 * sin(p), 4.6 * cos(p)),
      0.12 * cos(a * 2),
      "YXZ",
    );
    bones.forEach((b, i) => {
      b.rotation.z = (i ? 0.21 : 0.05) * sin(t * 2.1 - i * 0.65);
    });
    fins.forEach((f, i) => {
      f.rotation.x = (i ? 1 : -1) * (0.18 + 0.26 * sin(t * 1.7));
    });
    orbit.rotation.y = t * 0.32;
    cars.forEach((c, i) => {
      const u = ((a / tau) * 2 + 0.09 - (i * 3.03) / length + 2) % 1;
      const v = rail.getTangentAt(u);
      c.position.copy(rail.getPointAt(u));
      c.rotation.set(0, -Math.atan2(v.z, v.x), Math.asin(v.y), "YXZ");
    });
    const phone = camera.aspect < 0.92;
    camera.position.set(1 + sin(a) * 4, 4.2 + sin(a - 0.3) * 1.5, phone ? 30 : 22 + cos(a) * 2.7);
    camera.lookAt(phone ? -5 : 2.5, phone ? 1 : 3.6 - 1.22 * cos(a - 4.5), 0);
    dots.rotation.y = a;
    gl.render(scene, camera);
  }
  function lost(e: Event) {
    e.preventDefault();
    onLost();
  }
  canvas.addEventListener("webglcontextlost", lost);
  frame = requestAnimationFrame(draw);
  return () => {
    cancelAnimationFrame(frame);
    resizer.disconnect();
    canvas.removeEventListener("webglcontextlost", lost);
    scene.traverse((obj) => {
      if (obj instanceof T.Mesh || obj instanceof T.Points) {
        obj.geometry.dispose();
        for (const m of [obj.material].flat()) m.dispose();
      }
    });
    body.skeleton.dispose();
    gl.dispose();
  };
}
