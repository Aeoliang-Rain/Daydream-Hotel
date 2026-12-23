import * as T from "three";
import { batch, ell, jewel, line, material, part, point, setMaterial, tau } from "./SkyKit";

const { sin, cos } = Math;
// The head section stays rigid. Four successive joints blend from the midsection
// to the peduncle so a wave reaches the flukes after the body starts to rise.
function body(skin: T.Material, belly: T.Material, lite: boolean) {
  const outline = [
    [-3.32, 0.09],
    [-2.86, 0.19],
    [-2.35, 0.29],
    [-1.72, 0.48],
    [-0.95, 0.79],
    [-0.16, 1.05],
    [0.7, 1.21],
    [1.39, 1.25],
    [1.94, 1.16],
    [2.34, 1.01],
    [2.66, 0.77],
    [2.89, 0.51],
    [3.02, 0.25],
    [3.06, 0],
  ] as const;
  const meridian = new T.CatmullRomCurve3(outline.map(([x, r]) => point(x, r, 0)));
  const rings = meridian.getPoints(lite ? 32 : 52);
  const sections = lite ? 28 : 44;
  const geo = new T.LatheGeometry(
    rings.map((p) => new T.Vector2(p.y, p.x)),
    sections,
  );
  geo.rotateZ(-Math.PI / 2);
  geo.scale(1, 0.87, 1);
  const bones = Array.from({ length: 5 }, () => new T.Bone());
  bones.slice(1).forEach((b, i) => {
    b.position.x = -0.8;
    bones[i]!.add(b);
  });
  const bind: number[] = [];
  const weights: number[] = [];
  const pos = geo.getAttribute("position");
  for (let i = 0; i < pos.count; i++) {
    const f = T.MathUtils.clamp(-pos.getX(i) / 0.8, 0, 3.999);
    const j = Math.floor(f);
    bind.push(j, j + 1, 0, 0);
    weights.push(1 - f + j, f - j, 0, 0);
  }
  geo.setAttribute("skinIndex", new T.Uint16BufferAttribute(bind, 4));
  geo.setAttribute("skinWeight", new T.Float32BufferAttribute(weights, 4));
  const arc = (rings.length - 1) * 6;
  const start = lite ? 2 : 3;
  const arcs = sections / 2 - 2 * start;
  geo.addGroup(0, arc * start, 0);
  geo.addGroup(arc * start, arc * arcs, 1);
  geo.addGroup(arc * (start + arcs), arc * (sections - start - arcs), 0);
  const mesh = new T.SkinnedMesh(geo, [skin, belly]);
  mesh.add(bones[0]!);
  mesh.bind(new T.Skeleton(bones));
  mesh.frustumCulled = false;
  mesh.castShadow = true;
  return { mesh, bones, rings };
}
// Swept foils. A fluke pitches with the last joint. Pectorals also roll when steering.
function foil(tail: boolean) {
  const shape = new T.Shape();
  shape.moveTo(0.08, 0);
  if (tail) {
    shape.bezierCurveTo(0.18, 0.9, -0.55, 1.16, -0.95, 1.83);
    shape.bezierCurveTo(-1.22, 1.18, -1.08, 0.67, -0.38, 0);
  } else {
    shape.bezierCurveTo(0.24, 0.88, -0.85, 1.48, -1.84, 1.58);
    shape.bezierCurveTo(-1.62, 1.04, -1.01, 0.45, -0.52, 0);
  }
  shape.closePath();
  const geo = new T.ExtrudeGeometry(shape, {
    steps: 1,
    depth: 0.07,
    bevelThickness: 0.075,
    bevelSize: 0.06,
    bevelSegments: 3,
    curveSegments: 12,
  });
  geo.translate(0, 0, -0.035);
  geo.rotateX(Math.PI / 2);
  return geo;
}
function path(a: number, out: T.Vector3) {
  const u = a - 0.56 + 0.18 * sin(a);
  return out.set(-4.85 * sin(u), 10.45 + 0.58 * cos(2 * a) - 0.5 * sin(a), -3.4 + 5.3 * cos(u));
}
export function whale(scene: T.Scene, night: boolean, lite: boolean) {
  const skin = material(night ? 0x7399fa : 0x3b5fc8, night ? 0.23 : 0.04);
  const belly = material(night ? 0xd7eaff : 0xfff1d3, 0.24);
  const outline = material(0x183063, 0.04);
  const gloss = material(0xfffbf2, 1);
  const gold = material(0xffbd53, night ? 1.15 : 0.46);
  const root = new T.Group();
  scene.add(root);
  const { mesh, bones, rings } = body(skin, belly, lite);
  root.add(mesh);
  const details = new T.Group();
  root.add(details);
  const fins: T.Mesh[] = [];
  const wing = foil(false);
  const fluke = foil(true);
  const star = jewel();
  for (const sign of [-1, 1]) {
    // Center of each eye lies just proud of the cheek at this longitudinal ring.
    ell(details, outline, 1.94, -0.105, 1.163 * sign, 0.135, 0.138, 0.079, 18);
    ell(details, gloss, 1.985, -0.06, 1.234 * sign, 0.041, 0.041, 0.028, 10);
    ell(details, gloss, 1.9, -0.16, 1.221 * sign, 0.017, 0.017, 0.014, 8);
    line(
      details,
      outline,
      [
        point(2.22, -0.28, 1.048 * sign),
        point(2.4, -0.37, 0.89 * sign),
        point(2.77, -0.29, 0.6 * sign),
        point(2.99, -0.18, 0.25 * sign),
        point(3.035, -0.135, 0),
      ],
      0.016,
    );
    if (!lite)
      for (let i = 0; i < 3; i++) {
        const u = 0.29 + i * 0.24;
        const v = Math.sqrt(1 - u * u);
        line(
          details,
          skin,
          rings
            .filter(({ x }) => x >= 1.36 && x <= 2.99)
            .map(({ x, y }) => point(x, -(y + 0.014) * 0.87 * v, (y + 0.014) * u * sign)),
          0.008,
          24,
        );
      }
    for (const [x, y, z, r] of [
      [1.29, 0.18, 1.251, 0.055],
      [0.88, 0.31, 1.203, 0.043],
      [0.28, 0.22, 1.138, 0.049],
      [-0.12, 0.38, 0.984, 0.03],
      [1.46, -0.01, 1.245, 0.026],
    ] as const) {
      ell(details, gloss, x, y, z * sign, r, r, r, 7);
    }
    const gem = part(details, star, gold, 1.61, 0.52, 1.096 * sign);
    gem.rotation.x = -0.49 * sign;
    gem.scale.set(0.19, 0.23, 0.18);
    const fin = part(root, wing, skin, 0.62, -0.23, 0.93 * sign);
    fin.scale.z = sign;
    fins.push(fin);
    const tail = part(bones[4]!, fluke, skin, 0, 0, 0.035 * sign);
    tail.scale.z = sign;
    tail.rotation.x = 0.11 * sign;
  }
  const crest = ell(details, skin, -0.65, 0.69, 0, 0.46, 0.26, 0.1);
  crest.rotation.z = -0.55;
  batch(details, false);
  const band = new T.Group();
  root.add(band);
  band.position.x = -0.61;
  band.rotation.set(-0.48, 0.06, 0.29);
  const ring = part(band, new T.TorusGeometry(1.93, 0.017, 5, lite ? 60 : 96), gold);
  ring.rotation.x = Math.PI / 2;
  ring.scale.y = 0.8;
  const charm = part(band, star, gold);
  charm.scale.setScalar(0.21);
  const track = new T.InstancedMesh(star, gold, lite ? 18 : 42);
  track.frustumCulled = false;
  scene.add(track);
  const marker = new T.Object3D();
  const tangent = point(0, 0, 0);
  function swim(a: number) {
    path(a, root.position);
    path(a + 0.002, tangent)
      .sub(root.position)
      .normalize();
    root.rotation.set(
      0.193 * sin(a + 0.64),
      -Math.atan2(tangent.z, tangent.x),
      Math.asin(tangent.y) * 0.49 + 0.06 * sin(8 * a),
      "YXZ",
    );
    bones.forEach((b, i) => {
      b.rotation.z = (i ? 0.185 : 0.022) * sin(8 * a - i * 0.58);
    });
    fins.forEach((f, i) => {
      f.rotation.x = (i ? 1 : -1) * (0.39 + 0.29 * sin(5 * a + 0.3));
    });
    const phase = 3 * a + 0.22;
    charm.position.set(1.93 * cos(phase), 0, 1.544 * sin(phase));
    charm.rotation.y = -root.rotation.y;
    // A delayed trail follows the actual curved swimming path, not the camera.
    for (let i = 0; i < track.count; i++) {
      const delay = i / track.count;
      path(a - 0.68 - 0.84 * delay, marker.position);
      marker.position.y += 0.43 * sin(2 * i + 4 * a);
      marker.position.z += 0.3 * cos(i * 4 + a);
      marker.rotation.y = i + 3 * a;
      const size = (i % 7 === 0 ? 0.16 : 0.068) * (1 - delay) * (0.8 + 0.4 * sin(i + 4 * a));
      marker.scale.setScalar(size);
      marker.updateMatrix();
      track.setMatrixAt(i, marker.matrix);
    }
    track.instanceMatrix.needsUpdate = true;
  }
  function theme(next: boolean) {
    setMaterial(skin, next ? 0x7399fa : 0x3b5fc8, next ? 0.23 : 0.04);
    setMaterial(belly, next ? 0xd7eaff : 0xfff1d3, 0.24);
    setMaterial(gold, 0xffbd53, next ? 1.15 : 0.46);
  }
  return { swim, theme };
}
