import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";
const product = process.env.VITE_PRODUCT ?? "traveler";
if (!["traveler", "studio", "admin"].includes(product)) throw Error("Unknown product");
process.env.VITE_PRODUCT = product;
export default defineConfig({
  root: fileURLToPath(new URL(".", import.meta.url)),
  base: "./",
  plugins: [react()],
  build: {
    outDir: `dist/${product}`,
    emptyOutDir: true,
    assetsInlineLimit: 2048,
    chunkSizeWarningLimit: 850,
  },
  server: {
    host: "127.0.0.1",
    strictPort: true,
    proxy: {
      "/client": {
        target: `http://127.0.0.1:${{ traveler: 4931, studio: 4932, admin: 4933 }[product]}`,
      },
    },
  },
});
