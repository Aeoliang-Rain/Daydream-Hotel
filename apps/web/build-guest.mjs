import { build } from "esbuild";
await build({
  entryPoints: ["src/guest.tsx"],
  bundle: true,
  format: "iife",
  platform: "browser",
  target: "es2022",
  minify: true,
  jsx: "automatic",
  define: { "process.env.NODE_ENV": '"production"' },
  outfile: "src/guest-runtime.txt",
});
