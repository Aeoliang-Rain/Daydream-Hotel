// @vitest-environment jsdom
import * as T from "three";
import { afterEach, describe, expect, it, vi } from "vitest";
import { whale } from "./SkyWhale";
import { world } from "./SkyWorld";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("3D arrival scene in-place theme switching (UI-11 / PERF-03)", () => {
  it("switches world and whale themes in-place with zero geometry/material allocations or disposals", () => {
    const scene = new T.Scene();
    const whaleScene = whale(scene, false, true);
    const worldScene = world(scene, false, true);

    const geometriesBefore = new Set<T.BufferGeometry>();
    const materialsBefore = new Set<T.Material>();
    let meshCountBefore = 0;
    scene.traverse((obj) => {
      if (obj instanceof T.Mesh || obj instanceof T.Points) {
        meshCountBefore++;
        geometriesBefore.add(obj.geometry);
        for (const m of [obj.material].flat()) materialsBefore.add(m);
      }
    });
    expect(meshCountBefore).toBeGreaterThan(0);

    const disposeGeo = vi.spyOn(T.BufferGeometry.prototype, "dispose");
    const disposeMat = vi.spyOn(T.Material.prototype, "dispose");

    // Animate a frame in day mode, toggle to night, animate, toggle back to day.
    worldScene.animate(0.5);
    whaleScene.swim(0.5);
    worldScene.theme(true);
    whaleScene.theme(true);
    worldScene.animate(1.0);
    whaleScene.swim(1.0);
    worldScene.theme(false);
    whaleScene.theme(false);

    expect(disposeGeo).not.toHaveBeenCalled();
    expect(disposeMat).not.toHaveBeenCalled();

    const geometriesAfter = new Set<T.BufferGeometry>();
    const materialsAfter = new Set<T.Material>();
    let meshCountAfter = 0;
    scene.traverse((obj) => {
      if (obj instanceof T.Mesh || obj instanceof T.Points) {
        meshCountAfter++;
        geometriesAfter.add(obj.geometry);
        for (const m of [obj.material].flat()) materialsAfter.add(m);
      }
    });
    expect(meshCountAfter).toBe(meshCountBefore);
    expect(geometriesAfter).toEqual(geometriesBefore);
    expect(materialsAfter).toEqual(materialsBefore);

    // Clean up resources after verification.
    for (const geo of geometriesBefore) geo.dispose();
    for (const mat of materialsBefore) mat.dispose();
  });
});
