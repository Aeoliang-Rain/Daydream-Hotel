import * as T from "three";
import { mergeGeometries } from "three/examples/jsm/utils/BufferGeometryUtils.js";

export const tau = 2 * Math.PI;
export const point = (x: number, y: number, z: number) => new T.Vector3(x, y, z);

export function material(tint: number, glow = 0, metal = 0.12) {
  const paint = new T.MeshStandardMaterial({
    emissive: tint,
    emissiveIntensity: glow,
    roughness: 0.52,
    metalness: metal,
  });
  paint.color.setHex(tint);
  return paint;
}
export function setMaterial(paint: T.MeshStandardMaterial, tint: number, glow = 0) {
  paint.color.setHex(tint);
  paint.emissive.setHex(tint);
  paint.emissiveIntensity = glow;
}
export function part(g: T.Object3D, geo: T.BufferGeometry, paint: T.Material, x = 0, y = 0, z = 0) {
  const mesh = new T.Mesh(geo, paint);
  mesh.position.set(x, y, z);
  g.add(mesh);
  return mesh;
}
export function box(
  g: T.Object3D,
  m: T.Material,
  w: number,
  h: number,
  d: number,
  x: number,
  y: number,
  z: number,
) {
  return part(g, new T.BoxGeometry(w, h, d), m, x, y, z);
}
export function ell(
  g: T.Object3D,
  m: T.Material,
  x: number,
  y: number,
  z: number,
  w: number,
  h: number,
  d: number,
  segments = 14,
) {
  const p = part(
    g,
    new T.SphereGeometry(1, segments, Math.max(6, Math.floor(segments * 0.7))),
    m,
    x,
    y,
    z,
  );
  p.scale.set(w, h, d);
  return p;
}
export function line(g: T.Object3D, m: T.Material, knots: T.Vector3[], r: number, steps = 16) {
  return part(g, new T.TubeGeometry(new T.CatmullRomCurve3(knots), steps, r, 5), m);
}
// Bake only rigid, direct children. Independent moving joints, wheels and cars stay intact.
export function batch(g: T.Group, shadows = true) {
  const batches = new Map<T.Material, T.BufferGeometry[]>();
  for (const child of [...g.children]) {
    if (
      !(child instanceof T.Mesh) ||
      child instanceof T.SkinnedMesh ||
      Array.isArray(child.material)
    )
      continue;
    const geo = child.geometry.index ? child.geometry.toNonIndexed() : child.geometry.clone();
    child.updateMatrix();
    geo.applyMatrix4(child.matrix);
    geo.clearGroups();
    const geos = batches.get(child.material) ?? [];
    geos.push(geo);
    batches.set(child.material, geos);
    child.removeFromParent();
  }
  for (const [paint, geos] of batches) {
    const combined = mergeGeometries(geos);
    const mesh = part(g, combined, paint);
    mesh.castShadow = shadows;
    mesh.receiveShadow = shadows;
    for (const geo of geos) geo.dispose();
  }
  return g;
}
// A local 3D four-pointed star, also used for the cloud whale's jewel.
export function jewel() {
  const s = new T.Shape();
  s.moveTo(0, 1);
  s.quadraticCurveTo(0.09, 0.08, 0.82, 0);
  s.quadraticCurveTo(0.09, -0.08, 0, -1);
  s.quadraticCurveTo(-0.09, -0.08, -0.82, 0);
  s.quadraticCurveTo(-0.09, 0.08, 0, 1);
  return new T.ExtrudeGeometry(s, { depth: 0.08, curveSegments: 4, bevelEnabled: false });
}
