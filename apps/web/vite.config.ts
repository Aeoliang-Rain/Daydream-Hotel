import { webLightTheme } from "@fluentui/react-components";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";
import { VitePWA } from "vite-plugin-pwa";

export default defineConfig({
  plugins: [
    react(),
    {
      name: "theme-color",
      transformIndexHtml: {
        order: "pre",
        handler: (html) => html.replace("%DH_THEME_COLOR%", webLightTheme.colorNeutralBackground1),
      },
    },
    tailwindcss(),
    process.env.VITE_ENABLE_PWA === "true" &&
      VitePWA({
        registerType: "autoUpdate",
        includeAssets: ["icons/icon.svg"],
        // File selection is local-only. Never register a multipart share target.
        manifest: {
          name: "Daydream Hotel",
          short_name: "Daydream",
          description: "可自托管的跨平台创意小程序平台",
          theme_color: webLightTheme.colorNeutralBackground1,
          background_color: webLightTheme.colorNeutralBackground2,
          display: "standalone",
          start_url: "/",
          icons: [
            {
              src: "/icons/icon.svg",
              sizes: "any",
              type: "image/svg+xml",
              purpose: "any",
            },
            { src: "/icons/icon-192.png", sizes: "192x192", type: "image/png" },
            { src: "/icons/icon-512.png", sizes: "512x512", type: "image/png" },
            {
              src: "/icons/maskable.png",
              sizes: "512x512",
              type: "image/png",
              purpose: "maskable",
            },
          ],
        },
        workbox: {
          globIgnores: [
            "**/guest-runtime-*.js",
            "**/password-dictionaries-*.js",
            "**/password-policy-*.js",
          ],
          navigateFallback: "/index.html",
          // 严禁 Service Worker 将 /api/docs、/api/openapi.json 或 /api/v1/files/* 拦截回退为 SPA index.html
          navigateFallbackDenylist: [/^\/api(\/|$)/],
        },
      }),
  ],
  build: {
    sourcemap: false,
    manifest: true,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes("@fluentui/") || id.includes("@griffel/")) return "fluent";
          if (id.includes("@zxcvbn-ts")) return "password-dictionaries";
          if (/node_modules\/(react|react-dom|scheduler)\//.test(id)) return "react";
          if (id.includes("node_modules/zod/")) return "schemas";
        },
      },
    },
  },
  resolve: { dedupe: ["react", "react-dom"] },
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: process.env.VITE_DEV_API_PROXY ?? "http://localhost:3000",
        changeOrigin: true,
        ws: true,
      },
    },
  },
});
