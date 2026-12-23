import * as T from "three";
import { RoundedBoxGeometry } from "three/examples/jsm/geometries/RoundedBoxGeometry.js";
import { batch, box, ell, jewel, line, material, part, point, setMaterial, tau } from "./SkyKit";
const { sin, cos } = Math;
const paint = (night: boolean) => ({
  cream: material(night ? 0x54558d : 0xffe8bb, night ? 0.08 : 0),
  blue: material(night ? 0x202f6b : 0x355984, 0.05),
  edge: material(night ? 0x9773a3 : 0xce8441, 0.09, 0.35),
  glass: material(night ? 0x243c85 : 0x6894c6, 0.18),
  light: material(night ? 0xffad4d : 0xffcb62, night ? 1.48 : 0.22),
  carWindow: material(night ? 0xffad4d : 0x6894c6, night ? 1.48 : 0.18),
  dark: material(night ? 0x172145 : 0x304168, 0.035),
  lacquer: material(night ? 0x902644 : 0xb43e39, 0.09),
});
type Paint = ReturnType<typeof paint>;
function applyPaint(p: Paint, night: boolean) {
  setMaterial(p.cream, night ? 0x54558d : 0xffe8bb, night ? 0.08 : 0);
  setMaterial(p.blue, night ? 0x202f6b : 0x355984, 0.05);
  setMaterial(p.edge, night ? 0x9773a3 : 0xce8441, 0.09);
  setMaterial(p.glass, night ? 0x243c85 : 0x6894c6, 0.18);
  setMaterial(p.light, night ? 0xffad4d : 0xffcb62, night ? 1.48 : 0.22);
  setMaterial(p.carWindow, night ? 0xffad4d : 0x6894c6, night ? 1.48 : 0.18);
  setMaterial(p.dark, night ? 0x172145 : 0x304168, 0.035);
  setMaterial(p.lacquer, night ? 0x902644 : 0xb43e39, 0.09);
}
function hotel(scene: T.Scene, p: Paint, lite: boolean) {
  const g = new T.Group();
  g.position.set(0, -3, -4.2);
  scene.add(g);
  const star = jewel();
  const roofSegments = lite ? 12 : 20;
  for (const [x, h, r, z] of [
    [0, 8.1, 2.08, 0],
    [-3.1, 6.64, 1.42, 0.2],
    [3, 6.14, 1.49, -0.2],
    [0, 4.52, 2.18, 2.22],
    [-5.02, 4.9, 0.94, 0.2],
    [5.21, 4.4, 1.12, 0.5],
    [-2.9, 4.35, 0.95, 2.17],
    [3.4, 3.85, 1.04, 2.42],
  ] as const) {
    const drum = (a: number, b: number, length: number, y: number, m: T.Material) =>
      part(g, new T.CylinderGeometry(a, b, length, roofSegments), m, x, y, z);
    drum(r, r, h, h / 2, p.cream);
    const count = Math.round(r * 7.25);
    for (let floor = h - 1; floor > 0.45; floor -= 1.31) {
      drum(r + 0.05, r + 0.045, 0.112, floor + 0.5, p.edge);
      for (let j = 0; j < count; j++) {
        const a = (j * tau) / count;
        if (cos(a) < -0.56) continue;
        const wx = x + (r + 0.014) * sin(a);
        const wz = z + (r + 0.014) * cos(a);
        const pane = (j + Math.floor(8 * floor)) % 5 < 2 ? p.glass : p.light;
        box(g, pane, 0.37, 0.59, 0.08, wx, floor - 0.12, wz).rotation.y = a;
        ell(g, pane, wx, floor + 0.175, wz, 0.185, 0.185, 0.04, 8).rotation.y = a;
        box(g, p.edge, 0.03, 0.72, 0.11, wx, floor - 0.05, wz).rotation.y = a;
      }
    }
    drum(r + 0.12, r + 0.14, 0.19, h - 0.1, p.edge);
    drum(r + 0.23, r + 0.13, 0.19, h + 0.07, p.cream);
    const top = h + r * 1.38 + 0.12;
    const roof = part(
      g,
      new T.LatheGeometry(
        [
          new T.Vector2(r + 0.24, 0),
          new T.Vector2(r * 0.93, 0.13 * r),
          new T.Vector2(r * 0.84, 0.56 * r),
          new T.Vector2(r * 0.61, 0.86 * r),
          new T.Vector2(r * 0.19, 1.16 * r),
          new T.Vector2(0.04, 1.38 * r),
        ],
        roofSegments,
      ),
      p.blue,
      x,
      h + 0.12,
      z,
    );
    roof.castShadow = true;
    for (let j = 0; j < (lite ? 6 : 10); j++) {
      const a = (j * tau) / (lite ? 6 : 10);
      const knot = (radius: number, y: number) =>
        point(x + (radius * r + 0.02) * sin(a), h + 0.12 + y * r, z + (radius * r + 0.02) * cos(a));
      line(
        g,
        p.edge,
        [
          knot(1.1, 0.01),
          knot(0.93, 0.13),
          knot(0.84, 0.56),
          knot(0.61, 0.86),
          knot(0.19, 1.16),
          knot(0.05, 1.38),
        ],
        0.022,
        9,
      );
    }
    drum(0.026, 0.069, 1.06, top + 0.46, p.edge);
    ell(g, p.light, x, top + 0.97, z, 0.083, 0.083, 0.083);
    part(g, star, p.light, x, top + 1, z).scale.setScalar(0.27);
    if (x === 0 || r > 1.3) {
      const flag = new T.Shape();
      flag.moveTo(0, 0);
      flag.quadraticCurveTo(0.31, 0.17, 0.8, 0.05);
      flag.lineTo(0.59, -0.07);
      flag.lineTo(0.8, -0.23);
      flag.quadraticCurveTo(0.25, -0.16, 0, -0.27);
      flag.closePath();
      part(g, new T.ShapeGeometry(flag), p.lacquer, x, top + 0.79, z);
    }
  }
  const clock = (radius: number, height: number, z: number, m: T.Material) => {
    part(g, new T.CylinderGeometry(radius, radius, height, 32), m, 0, 3.27, z).rotation.x =
      Math.PI / 2;
  };
  clock(1.07, 0.27, 4.43, p.blue);
  clock(0.96, 0.14, 4.58, p.edge);
  clock(0.84, 0.12, 4.63, p.light);
  for (let i = 0; i < 12; i++) {
    const a = (i * tau) / 12;
    box(g, p.dark, 0.053, 0.132, 0.02, 0.713 * sin(a), 3.27 + 0.713 * cos(a), 4.707).rotation.z =
      -a;
  }
  for (const [a, len] of [
    [0.9, 0.62],
    [-1.12, 0.47],
  ] as const)
    box(
      g,
      p.dark,
      0.052,
      len,
      0.02,
      sin(a) * len * 0.5,
      3.27 + cos(a) * len * 0.5,
      4.72,
    ).rotation.z = -a;
  ell(g, p.dark, 0, 3.27, 4.73, 0.1, 0.1, 0.04);
  batch(g);
}
function viaduct(scene: T.Scene, p: Paint, lite: boolean) {
  const rail = new T.CatmullRomCurve3(
    Array.from({ length: 24 }, (_, i) => {
      const a = (tau * i) / 24;
      return point(19 * cos(a), -0.54 + 0.68 * sin(2 * a + 0.45), -6.8 + 13.2 * sin(a));
    }),
    true,
  );
  rail.arcLengthDivisions = 768;
  const g = new T.Group();
  scene.add(g);
  const lengths = rail.getLength();
  for (const x of [-0.42, 0.42]) {
    const edge = new T.CatmullRomCurve3(
      Array.from({ length: 96 }, (_, i) => {
        const v = rail.getTangentAt(i / 96);
        return rail.getPointAt(i / 96).add(point(-v.z * x, -0.055, v.x * x));
      }),
      true,
    );
    part(g, new T.TubeGeometry(edge, 168, 0.06, 6, true), p.edge);
  }
  const spans = 24;
  const width = lengths / spans + 0.03;
  const shape = new T.Shape();
  shape.moveTo(-width / 2, -0.21);
  shape.lineTo(-width / 2, -5.8);
  shape.lineTo(-width * 0.445, -5.8);
  shape.lineTo(-width * 0.445, -2.64);
  shape.bezierCurveTo(-width * 0.445, 0.12, width * 0.445, 0.12, width * 0.445, -2.64);
  shape.lineTo(width * 0.445, -5.8);
  shape.lineTo(width / 2, -5.8);
  shape.lineTo(width / 2, -0.21);
  shape.closePath();
  const arch = new T.ExtrudeGeometry(shape, {
    depth: 0.86,
    bevelEnabled: false,
    curveSegments: lite ? 7 : 12,
  });
  arch.translate(0, 0, -0.43);
  for (let i = 0; i < spans; i++) {
    const a = rail.getPointAt(i / spans);
    const b = rail.getPointAt((i + 1) / spans);
    const center = rail.getPointAt((i + 0.5) / spans);
    const slope = b.clone().sub(a).normalize();
    const yaw = -Math.atan2(slope.z, slope.x);
    const incline = Math.asin(slope.y);
    const piece = part(g, arch, p.cream, (a.x + b.x) / 2, center.y, (a.z + b.z) / 2);
    piece.rotation.set(0, yaw, incline, "YXZ");
    box(
      g,
      p.dark,
      width,
      0.21,
      1.12,
      piece.position.x,
      center.y - 0.2,
      piece.position.z,
    ).rotation.copy(piece.rotation);
    box(
      g,
      p.edge,
      width,
      0.082,
      1.15,
      piece.position.x,
      center.y - 0.32,
      piece.position.z,
    ).rotation.copy(piece.rotation);
    box(g, p.blue, 0.58, 6, 1.08, a.x, a.y - 3.52, a.z).rotation.y = yaw;
    box(g, p.edge, 0.87, 0.21, 1.36, a.x, a.y - 0.62, a.z).rotation.y = yaw;
  }
  batch(g);
  return rail;
}
function train(scene: T.Scene, p: Paint, rail: T.CatmullRomCurve3, lite: boolean) {
  const wheels: T.Group[] = [];
  const body = new RoundedBoxGeometry(2.88, 1.052, 1.04, lite ? 1 : 2, 0.14);
  const wheel = new T.CylinderGeometry(0.234, 0.234, 0.1, 12);
  const rim = new T.CylinderGeometry(0.138, 0.138, 0.11, 12);
  wheel.rotateX(Math.PI / 2);
  rim.rotateX(Math.PI / 2);
  const cars = Array.from({ length: 6 }, (_, i) => {
    const g = new T.Group();
    scene.add(g);
    if (i === 0) {
      box(g, p.lacquer, 1.11, 1.33, 1.01, -0.8, 0.98, 0);
      box(g, p.edge, 1.34, 0.14, 1.22, -0.82, 1.65, 0);
      for (const z of [-0.52, 0.52]) box(g, p.light, 0.55, 0.56, 0.04, -0.78, 1.17, z);
      const barrel = (x: number, h: number, r: number, m: T.Material) => {
        part(g, new T.CylinderGeometry(r, r, h, 18), m, x, 0.86, 0).rotation.z = -Math.PI / 2;
      };
      barrel(0.48, 1.85, 0.51, p.blue);
      for (const x of [-0.18, 0.44, 1.01, 1.34]) barrel(x, 0.09, 0.54, p.edge);
      barrel(1.42, 0.09, 0.365, p.dark);
      barrel(1.49, 0.12, 0.214, p.light);
      part(g, new T.CylinderGeometry(0.184, 0.215, 0.44, 12), p.dark, 0.95, 1.43);
      part(g, new T.CylinderGeometry(0.28, 0.184, 0.2, 12), p.edge, 0.95, 1.72);
      ell(g, p.light, 0.1, 1.34, 0, 0.17, 0.15, 0.17);
    } else {
      part(g, body, p.lacquer, 0, 0.95, 0);
      box(g, p.dark, 2.94, 0.16, 1.13, 0, 1.48, 0);
      box(g, p.edge, 2.96, 0.076, 1.18, 0, 1.405, 0);
      for (const sign of [-1, 1]) {
        box(g, p.cream, 2.79, 0.53, 0.04, 0, 1.02, 0.516 * sign);
        for (let j = -2; j <= 2; j++)
          box(g, p.carWindow, 0.384, 0.406, 0.025, j * 0.524, 1.012, 0.54 * sign);
        box(g, p.edge, 2.76, 0.08, 0.02, 0, 0.6, 0.523 * sign);
      }
    }
    box(g, p.dark, 3.045, 0.18, 0.968, 0, 0.395, 0);
    box(g, p.edge, 2.977, 0.081, 1.09, 0, 0.47, 0);
    for (const x of [-1, 0.94]) {
      const pair = new T.Group();
      g.add(pair);
      pair.position.set(x, 0.237, 0);
      for (const z of [-0.445, 0.445]) {
        part(pair, wheel, p.dark, 0, 0, z);
        part(pair, rim, p.edge, 0, 0, z);
        box(pair, p.dark, 0.204, 0.051, 0.122, 0, 0, z);
      }
      batch(pair);
      for (const hub of pair.children) hub.castShadow = false;
      wheels.push(pair);
    }
    batch(g);
    for (const mesh of g.children)
      if (mesh instanceof T.Mesh) mesh.castShadow = mesh.material === p.lacquer;
    return g;
  });
  const steam = new T.InstancedMesh(
    new T.SphereGeometry(1, 8, 6),
    new T.MeshBasicMaterial({ transparent: true, opacity: 0.4, depthWrite: false }),
    lite ? 8 : 14,
  );
  steam.frustumCulled = false;
  scene.add(steam);
  const marker = new T.Object3D();
  const front = new T.Vector3();
  const back = new T.Vector3();
  const length = rail.getLength();
  const phase = (a: number) =>
    0.24 + (2 * a) / tau + 0.044 * sin(2 * a) - 0.084 * sin(a) - 0.135 * (1 - cos(a));
  const knot = (s: number) => T.MathUtils.euclideanModulo(s, 1);
  function run(a: number) {
    const lead = phase(a);
    for (const wheel of wheels) wheel.rotation.z = (-tau * 146 * lead) / 2;
    cars.forEach((c, i) => {
      const u = knot(lead - (i * 3.08) / length);
      rail.getPointAt(knot(u + 0.99 / length), front);
      rail.getPointAt(knot(u - 0.99 / length), back);
      c.position.lerpVectors(front, back, 0.5);
      front.sub(back).normalize();
      c.rotation.set(0, -Math.atan2(front.z, front.x), Math.asin(front.y), "YXZ");
    });
    for (let i = 0; i < steam.count; i++) {
      const age = ((a * 20) / tau + i / steam.count) % 1;
      rail.getPointAt(knot(phase(a - age * 0.4) + 0.95 / length), marker.position);
      marker.position.y += 1.93 + age * (2.22 + sin(i) * 0.22);
      marker.position.z += 0.19 * sin(age * 12 + i);
      marker.scale.setScalar(0.058 + 0.34 * sin(Math.PI * age));
      marker.updateMatrix();
      steam.setMatrixAt(i, marker.matrix);
    }
    steam.instanceMatrix.needsUpdate = true;
  }
  return run;
}
function atmosphere(scene: T.Scene, night: boolean, lite: boolean) {
  let seed = 739;
  const rand = () => {
    seed = (seed * 16807) % 2147483647;
    return seed / 2147483647;
  };
  const layers: T.Group[] = [];
  const cloud = material(night ? 0x6365a2 : 0xc8d5ed, night ? 0.048 : 0.15);
  const puff = new T.SphereGeometry(1, lite ? 12 : 18, lite ? 8 : 13);
  for (let i = 0; i < 3; i++) {
    const layer = new T.Group();
    scene.add(layer);
    layers.push(layer);
    const count = lite ? 42 : 78;
    const clouds = new T.InstancedMesh(puff, cloud, count);
    layer.add(clouds);
    clouds.receiveShadow = true;
    const matrix = new T.Matrix4();
    for (let j = 0; j < count; j++) {
      const x = rand() * 52 - 26;
      const z = i === 0 ? -24 + rand() * 10 : i === 1 ? -9 + rand() * 11 : rand() * 6 + 6;
      const y = i === 0 ? -2 + rand() * 4 : i === 1 ? -4 + rand() * 1.8 : -6 + rand() * 2.5;
      const radius = 1.2 + rand() * 3;
      matrix.makeScale(radius, (0.36 + rand() * 0.33) * radius, radius * 0.78);
      matrix.setPosition(x, y, z);
      clouds.setMatrixAt(j, matrix);
    }
  }
  const stars = new T.BufferGeometry();
  stars.setAttribute(
    "position",
    new T.Float32BufferAttribute(
      Array.from({ length: lite ? 210 : 720 }, (_, i) =>
        i % 3 === 0 ? rand() * 53 - 26 : i % 3 === 1 ? rand() * 19 : rand() * 14 - 15,
      ),
      3,
    ),
  );
  const points = new T.Points(
    stars,
    new T.PointsMaterial({ size: night ? 0.076 : 0.068, transparent: true, opacity: 0.87 }),
  );
  points.material.color.setHex(night ? 0xffe4af : 0xffffff);
  scene.add(points);
  const sun = new T.Group();
  sun.position.set(7.8, 10.7, -15);
  scene.add(sun);
  const halo = new T.MeshBasicMaterial({ fog: false });
  halo.color.setHex(night ? 0xffebbe : 0xfffbd5);
  const moon = new T.Shape();
  moon.moveTo(0.43, 2.53);
  moon.bezierCurveTo(-3.45, 2.36, -3.78, -2.96, 0.2, -2.48);
  moon.quadraticCurveTo(1.64, -2.31, 2.25, -1.16);
  moon.bezierCurveTo(-0.54, -2.05, -1.28, 1.81, 0.43, 2.53);
  moon.closePath();
  const moonMesh = part(
    sun,
    new T.ExtrudeGeometry(moon, { depth: 0.11, curveSegments: 24, bevelEnabled: false }),
    halo,
  );
  const sunMesh = ell(sun, halo, 0, 0, 0, 2.94, 2.94, 2, 30);
  moonMesh.visible = night;
  sunMesh.visible = !night;
  const shine = halo.clone();
  shine.transparent = true;
  shine.opacity = night ? 0.087 : 0.18;
  shine.depthWrite = false;
  for (const r of [3.21, 3.68, 4.52]) ell(sun, shine, 0, 0, 0, r, r, r, 24);
  const spark = jewel();
  const flashes = new T.Group();
  scene.add(flashes);
  for (let i = 0; i < 15; i++) {
    part(flashes, spark, halo, rand() * 29 - 14, rand() * 13 + 4, -6 - rand() * 11).scale.setScalar(
      rand() * 0.2 + 0.07,
    );
  }
  batch(flashes, false);
  const arcs = new T.Group();
  scene.add(arcs);
  for (let i = 0; i < 3; i++) {
    const curved = [
      point(-25, 6 - i, -14),
      point(-13, 11 - i * 0.3, -12),
      point(1, 14.45 + i * 0.26, -11),
      point(13, 12 + i * 0.38, -12),
      point(22, 6 + i, -13),
    ];
    line(arcs, shine, curved, i === 0 ? 0.057 : 0.026, 40);
  }
  return {
    animate(a: number) {
      layers.forEach((g, i) => {
        g.position.set(1.74 * sin(a + i), 0.14 * sin(2 * a + 3 * i), 0.37 * cos(a + i));
      });
      points.rotation.y = 0.26 * sin(a);
      arcs.rotation.z = 0.079 * cos(a);
    },
    theme(next: boolean) {
      setMaterial(cloud, next ? 0x6365a2 : 0xc8d5ed, next ? 0.048 : 0.15);
      points.material.size = next ? 0.076 : 0.068;
      points.material.color.setHex(next ? 0xffe4af : 0xffffff);
      halo.color.setHex(next ? 0xffebbe : 0xfffbd5);
      shine.color.setHex(next ? 0xffebbe : 0xfffbd5);
      shine.opacity = next ? 0.087 : 0.18;
      moonMesh.visible = next;
      sunMesh.visible = !next;
    },
  };
}
export function world(scene: T.Scene, night: boolean, lite: boolean) {
  let isNight = night;
  const p = paint(night);
  const clouds = atmosphere(scene, night, lite);
  hotel(scene, p, lite);
  const rail = viaduct(scene, p, lite);
  const ride = train(scene, p, rail, lite);
  return {
    animate(a: number) {
      const glow = (isNight ? 1.34 : 0.22) + 0.12 * sin(3 * a);
      p.light.emissiveIntensity = glow;
      if (isNight) p.carWindow.emissiveIntensity = glow;
      clouds.animate(a);
      ride(a);
    },
    theme(next: boolean) {
      isNight = next;
      applyPaint(p, next);
      clouds.theme(next);
    },
  };
}
