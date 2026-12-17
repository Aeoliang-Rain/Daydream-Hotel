import {
  type NativeAdapter,
  type SafeConnectionSnapshot,
  configureDaydreamSdk,
  setNotificationSink,
  watchNativeConnection,
} from "@daydream/sdk/host";
import { ThemeProvider, Toaster, guestTheme, toast } from "@daydream/ui";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App.js";
import { Connection, needsHttpConfirmation } from "./shell/Connection.js";
import { EntryStatus, MoonGate } from "./shell/MoonGate.js";
import { OverlayBoundary } from "./shell/OverlayBoundary";
import { configureCatalogFromProfile } from "./shell/catalog.js";
import { installGlobalDiagnosticHooks } from "./shell/diagnostics.js";
import "./styles/globals.css";

installGlobalDiagnosticHooks();
setNotificationSink((intent, text) => toast[intent](text));
const uploadMb = import.meta.env.VITE_MAX_UPLOAD_SIZE_MB ?? "15";
if (!/^(?:[1-9]|1\d|2[0-5])$/.test(uploadMb)) throw new Error("上传上限必须为 1 至 25 MiB 的整数");

export async function mount(bridge?: NativeAdapter) {
  if ((import.meta.env.VITE_REQUIRE_BRIDGE === "true") !== !!bridge)
    throw Error("HOST_UNAVAILABLE");
  const rootEl = document.getElementById("root");
  if (!rootEl) throw Error("Missing root");
  const root = createRoot(rootEl);
  let queryClient: QueryClient | undefined;
  let pendingWipeStorage: boolean | undefined;
  const reset = (options?: { wipeStorage?: boolean }) => {
    const wipeStorage = options?.wipeStorage ?? true;
    pendingWipeStorage = wipeStorage;
    configureDaydreamSdk({ requireBridge: true }, { wipeStorage });
    if (wipeStorage) {
      queryClient?.clear();
      root.render(
        <MoonGate>
          <EntryStatus>正在切换连接…</EntryStatus>
        </MoonGate>,
      );
    }
  };
  const render = (snapshot?: SafeConnectionSnapshot) => {
    const wipeStorage = pendingWipeStorage ?? true;
    pendingWipeStorage = undefined;
    const g = snapshot?.connectionGeneration ?? 0;
    configureDaydreamSdk(
      {
        bridge,
        requireBridge: !!bridge,
        maxUploadSizeMb: Number(uploadMb),
        apiBaseUrl: snapshot?.profile.services.platformOrigin ?? "",
      },
      { wipeStorage },
    );
    if (bridge) configureCatalogFromProfile(snapshot?.profile);
    queryClient = new QueryClient({
      defaultOptions: { queries: { staleTime: 15000, retry: false, refetchOnWindowFocus: false } },
    });
    const confirmHttp = snapshot ? needsHttpConfirmation(snapshot.profile) : false;
    const connection = snapshot && (!snapshot.authenticatedUserId || confirmHttp) ? snapshot : null;
    root.render(
      <StrictMode>
        <QueryClientProvider key={g} client={queryClient}>
          {connection ? (
            <ThemeProvider theme={guestTheme("light")}>
              <>
                <Connection
                  signedIn={!!connection.authenticatedUserId}
                  onHttpConfirmed={confirmHttp ? () => render(connection) : undefined}
                />
                <OverlayBoundary name="通知">
                  <Toaster />
                </OverlayBoundary>
              </>
            </ThemeProvider>
          ) : (
            <App />
          )}
        </QueryClientProvider>
      </StrictMode>,
    );
  };
  if (!bridge) return render();
  root.render(
    <MoonGate>
      <EntryStatus>正在读取本机配置…</EntryStatus>
    </MoonGate>,
  );
  await watchNativeConnection(bridge, reset, render, () => {
    reset();
    root.render(
      <MoonGate>
        <p role="alert">无法验证当前连接。</p>
        <button type="button" className="moon-action" onClick={() => location.reload()}>
          重新连接
        </button>
      </MoonGate>,
    );
  });
}
if (import.meta.env.VITE_REQUIRE_BRIDGE !== "true") void mount();
