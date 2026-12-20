/** Defer both renderer creation and the scene module until the form has
 * painted. Cleanup must also work between the two frames or during idle. */
export function afterFormPaint(mobile: boolean, show: () => void) {
  let first = 0;
  let second = 0;
  let delay = 0;
  let idle: number | undefined;
  let live = true;
  function run() {
    if (live) show();
  }
  first = requestAnimationFrame(() => {
    second = requestAnimationFrame(() => {
      delay = window.setTimeout(
        () => {
          if (window.requestIdleCallback) idle = window.requestIdleCallback(run, { timeout: 1200 });
          else run();
        },
        mobile ? 420 : 32,
      );
    });
  });
  return () => {
    live = false;
    cancelAnimationFrame(first);
    cancelAnimationFrame(second);
    clearTimeout(delay);
    if (idle !== undefined) window.cancelIdleCallback(idle);
  };
}
// Reuse the WebGL2 context when starting Three. A software renderer is too
// costly for the login form in Android WebView. Never record the GPU name.
export function mobileContext(canvas: HTMLCanvasElement) {
  const gl = canvas.getContext("webgl2", {
    alpha: true,
    antialias: false,
    powerPreference: "low-power",
    failIfMajorPerformanceCaveat: true,
  });
  if (!gl || gl.isContextLost()) return null;
  const renderer = gl.getExtension("WEBGL_debug_renderer_info");
  const software = /swiftshader|llvmpipe|softpipe|software rasterizer/i;
  if (renderer && software.test(String(gl.getParameter(renderer.UNMASKED_RENDERER_WEBGL))))
    return null;
  return gl;
}
