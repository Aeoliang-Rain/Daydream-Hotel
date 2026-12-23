import { useEffect, useRef } from "react";
import { afterFormPaint, mobileContext } from "./ArrivalLoad";
import { hostPlatform } from "./connection";
import type { SkyPlayer } from "./scene";
import "./Arrival.css";

type NetworkHints = EventTarget & { saveData?: boolean };
export function Background({ night, motion }: { night: boolean; motion: string }) {
  const ref = useRef<HTMLCanvasElement>(null);
  const sync = useRef<((playing: boolean, night: boolean) => void) | undefined>(undefined);
  const off = motion === "off";
  useEffect(() => {
    const canvas = ref.current;
    if (!canvas || off) return;
    canvas.style.visibility = "hidden";
    const reduced = matchMedia("(prefers-reduced-motion:reduce)");
    const connection = (navigator as Navigator & { connection?: NetworkHints }).connection;
    let player: SkyPlayer | undefined;
    let playing = false;
    let night = false;
    let live = true;
    let lost = false;
    let loading = false;
    let scheduled: (() => void) | undefined;
    const mobile =
      hostPlatform === "android" ||
      (hostPlatform === "web" && /Android/i.test(navigator.userAgent));
    function cancel() {
      scheduled?.();
      scheduled = undefined;
    }
    function stop() {
      cancel();
      player?.dispose(!live && !lost);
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
        .then(async ({ sky }) => {
          if (!live || !playing || staticOnly() || document.hidden) return;
          const created = sky(canvas, night, fallback, context);
          if (created.ready) {
            await created.ready;
            if (!live || !playing || staticOnly() || document.hidden || lost) {
              created.dispose(!live && !lost);
              return;
            }
            created.theme(night);
          }
          player = created;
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
    sync.current = (next, dark) => {
      night = dark;
      player?.theme(night);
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
  }, [off]);
  useEffect(() => {
    sync.current?.(motion === "play", night);
  }, [motion, night]);
  return (
    <div className={`backdrop ${motion}`} aria-hidden="true">
      <canvas key={String(off)} ref={ref} />
    </div>
  );
}
