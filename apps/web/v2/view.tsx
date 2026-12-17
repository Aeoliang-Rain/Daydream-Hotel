import { useEffect, useRef } from "react";
export function Background({ night, motion }: { night: boolean; motion: string }) {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const canvas = ref.current!;
    const reduced = matchMedia("(prefers-reduced-motion:reduce)");
    let dispose: (() => void) | undefined;
    let live = true;
    const stop = () => {
      dispose?.();
      dispose = undefined;
      canvas.style.visibility = "hidden";
    };
    const start = () => {
      stop();
      if (
        motion !== "play" ||
        reduced.matches ||
        (navigator as Navigator & { connection?: { saveData?: boolean } }).connection?.saveData
      )
        return;
      void import("./scene")
        .then(({ sky }) => {
          if (!live || reduced.matches || dispose) return;
          canvas.style.visibility = "visible";
          dispose = sky(canvas, night, stop);
        })
        .catch(stop);
    };
    start();
    reduced.addEventListener("change", start);
    return () => {
      live = false;
      stop();
      reduced.removeEventListener("change", start);
    };
  }, [night, motion]);
  return (
    <div className={`backdrop ${motion}`} aria-hidden="true">
      <canvas ref={ref} />
    </div>
  );
}
