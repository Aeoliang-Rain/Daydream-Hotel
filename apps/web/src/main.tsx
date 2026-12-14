import { configureDaydreamSdk, setNotificationSink } from "@daydream/sdk/host";
import { toast } from "@daydream/ui";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App.js";
import "./styles/globals.css";

setNotificationSink((intent, text) => toast[intent](text));
const uploadMb = import.meta.env.VITE_MAX_UPLOAD_SIZE_MB ?? "15";
if (!/^(?:[1-9]|1\d|2[0-5])$/.test(uploadMb)) throw new Error("上传上限必须为 1 至 25 MiB 的整数");
const web = ["http:", "https:"].includes(location.protocol);
const native = !web && import.meta.env.VITE_REQUIRE_BRIDGE === "true";
configureDaydreamSdk({
  ...(native
    ? {
        authMode: "bearer" as const,
        hasBearerToken: () => "dh_session" in sessionStorage,
        getBearerToken: () => sessionStorage.getItem("dh_session"),
        setBearerToken: (value: string | null) =>
          value
            ? sessionStorage.setItem("dh_session", value)
            : sessionStorage.removeItem("dh_session"),
      }
    : { authMode: "cookie" as const }),
  requireBridge: !web,
  allowBridge: native,
  maxUploadSizeMb: Number(uploadMb),
  apiBaseUrl: "",
});

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 15_000,
      retry: false,
      refetchOnWindowFocus: false,
    },
  },
});

const rootEl = document.getElementById("root");
if (!rootEl) {
  throw new Error("Root #root container missing");
}

createRoot(rootEl).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <App />
    </QueryClientProvider>
  </StrictMode>,
);
