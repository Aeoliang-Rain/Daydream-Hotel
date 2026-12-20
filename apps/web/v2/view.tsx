import { useEffect, useRef } from "react";
import { afterFormPaint, mobileContext } from "./ArrivalLoad";
import type { SkyPlayer } from "./scene";
import "./Arrival.css";

type NetworkHints = EventTarget & { saveData?: boolean };
export function Background({ night, motion }: { night: boolean; motion: string }) {
  const ref = useRef<HTMLCanvasElement>(null);
  const sync = useRef<((playing: boolean) => void) | undefined>(undefined);
  const off = motion === "off";
  useEffect(() => {
    const canvas = ref.current;
    if (!canvas || off) return;
    canvas.style.visibility = "hidden";
    const reduced = matchMedia("(prefers-reduced-motion:reduce)");
    const connection = (navigator as Navigator & { connection?: NetworkHints }).connection;
    let player: SkyPlayer | undefined;
    let playing = false;
    let live = true;
    let lost = false;
    let loading = false;
    let scheduled: (() => void) | undefined;
    const mobile = /Android/i.test(navigator.userAgent);
    function cancel() {
      scheduled?.();
      scheduled = undefined;
    }
    function stop() {
      cancel();
      player?.dispose();
      player = undefined;
      if (canvas) canvas.style.visibility = "hidden";
    }
    function fallback() {
      if (!live) return;
      lost = true;
      stop();
    }
    const staticOnly = () => reduced.matches || connection?.saveData === true || lost;
    function update() {
      if (!live || !canvas) return;
      if (staticOnly()) {
        stop();
        return;
      }
      if (player) {
        player.play(playing);
        return;
      }
      if (!playing || document.hidden) {
        cancel();
        return;
      }
      if (loading || scheduled) return;
      scheduled = afterFormPaint(mobile, load);
    }
    function load() {
      scheduled = undefined;
      if (!live || !canvas || !playing || staticOnly() || document.hidden) return;
      let context: WebGL2RenderingContext | undefined;
      if (mobile) {
        try {
          context = mobileContext(canvas) ?? undefined;
        } catch {
          context = undefined;
        }
        if (!context) {
          fallback();
          return;
        }
      }
      loading = true;
      void import("./scene")
        .then(({ sky }) => {
          if (!live || !playing || staticOnly() || document.hidden) return;
          player = sky(canvas, night, fallback, context);
          player.play(true);
          if (!lost) canvas.style.visibility = "visible";
        })
        .catch(fallback)
        .finally(() => {
          loading = false;
        });
    }
    function restore() {
      lost = false;
      update();
    }
    sync.current = (next) => {
      playing = next;
      update();
    };
    canvas.addEventListener("webglcontextrestored", restore);
    reduced.addEventListener("change", update);
    connection?.addEventListener("change", update);
    document.addEventListener("visibilitychange", update);
    return () => {
      live = false;
      sync.current = undefined;
      canvas.removeEventListener("webglcontextrestored", restore);
      reduced.removeEventListener("change", update);
      connection?.removeEventListener("change", update);
      document.removeEventListener("visibilitychange", update);
      stop();
    };
  }, [night, off]);
  useEffect(() => {
    void night;
    sync.current?.(motion === "play");
  }, [motion, night]);
  return (
    <div className={`backdrop ${motion}`} aria-hidden="true">
      <canvas ref={ref} />
    </div>
  );
}
