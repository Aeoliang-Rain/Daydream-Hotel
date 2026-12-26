import type { CurrentUserDto } from "@daydream/contracts";
import { DaydreamHostProvider, apiFetch, onSessionReset, resolveApiUrl } from "@daydream/sdk/host";
import { Button, Skeleton, ThemeProvider, Toaster, guestTheme } from "@daydream/ui";
import { useQueryClient } from "@tanstack/react-query";
import {
  Component,
  type ErrorInfo,
  type ReactNode,
  Suspense,
  lazy,
  useEffect,
  useState,
} from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router";
import { AuthGate } from "./shell/AuthGate.js";
import { EntryStatus, MoonGate } from "./shell/MoonGate.js";
import { exportSanitizedDiagnostics, recordDiagnostic } from "./shell/diagnostics.js";
import { useShellStore } from "./shell/store.js";

const HostLayout = lazy(() =>
  import("./shell/HostLayout.js").then((m) => ({ default: m.HostLayout })),
);
const LobbyView = lazy(() =>
  import("./shell/LobbyView.js").then((m) => ({ default: m.LobbyView })),
);
const FeedView = lazy(() => import("./shell/FeedView.js").then((m) => ({ default: m.FeedView })));
const ChatView = lazy(() => import("./chat/ChatView.js"));
const AccountView = lazy(() =>
  import("./shell/AccountView.js").then((m) => ({ default: m.AccountView })),
);
const MiniAppHostContainer = lazy(() =>
  import("./shell/MiniAppHostContainer.js").then((m) => ({ default: m.MiniAppHostContainer })),
);
export function App() {
  const theme = useShellStore((s) => s.theme);
  return (
    <ThemeProvider theme={guestTheme(theme)}>
      <RootErrorBoundary>
        <Session />
      </RootErrorBoundary>
      <Toaster />
    </ThemeProvider>
  );
}
class RootErrorBoundary extends Component<
  { children: ReactNode },
  { error: Error | null; copied: boolean; copyFailed: boolean }
> {
  override state: { error: Error | null; copied: boolean; copyFailed: boolean } = {
    error: null,
    copied: false,
    copyFailed: false,
  };
  static getDerivedStateFromError(error: unknown) {
    return { error: error instanceof Error ? error : new Error(String(error)) };
  }
  override componentDidCatch(error: Error, info: ErrorInfo) {
    recordDiagnostic({
      level: "error",
      event: "react.error_boundary",
      message: error.message,
      data: { stack: error.stack, componentStack: info.componentStack },
    });
  }
  private returnToLobby = () => {
    if (typeof window !== "undefined" && window.location.pathname !== "/") {
      window.history.pushState(null, "", "/");
    }
    this.setState({ error: null, copied: false, copyFailed: false });
  };
  private reload = () => {
    window.location.reload();
  };
  private copyDiagnostics = async () => {
    const report = exportSanitizedDiagnostics({
      source: "root_error_boundary",
      error: this.state.error?.message ?? "unknown",
      stack: this.state.error?.stack,
    });
    try {
      await navigator.clipboard.writeText(report);
      this.setState({ copied: true, copyFailed: false });
    } catch {
      this.setState({ copied: false, copyFailed: true });
    }
  };
  override render() {
    if (!this.state.error) return this.props.children;
    return (
      <main
        role="alert"
        className="flex min-h-dvh flex-col items-center justify-center gap-4 bg-background p-6 text-center"
      >
        <div className="max-w-md space-y-2">
          <h1 className="text-lg font-semibold">页面暂时无法显示</h1>
          <p className="text-sm text-muted-foreground">
            应用遇到未处理的错误，已记录脱敏诊断信息。
          </p>
        </div>
        <div className="flex flex-wrap justify-center gap-2">
          <Button type="button" onClick={this.returnToLobby}>
            返回大堂
          </Button>
          <Button type="button" variant="outline" onClick={this.reload}>
            重新加载
          </Button>
          <Button type="button" variant="outline" onClick={() => void this.copyDiagnostics()}>
            {this.state.copied ? "已复制脱敏诊断" : "复制脱敏诊断"}
          </Button>
        </div>
        {this.state.copyFailed && (
          <output className="text-xs text-muted-foreground">
            无法写入剪贴板，请检查浏览器权限
          </output>
        )}
      </main>
    );
  }
}
function Session() {
  const [currentUser, setCurrentUser] = useState<CurrentUserDto | null>(null);
  const [checkingSession, setCheckingSession] = useState(true);
  const queryClient = useQueryClient();

  useEffect(
    () =>
      onSessionReset(({ wipeStorage }) => {
        if (!wipeStorage) return;
        void import("./chat/history").then(({ resetHistory }) => resetHistory());
        queryClient.clear();
        setCurrentUser(null);
      }),
    [queryClient],
  );
  useEffect(() => {
    let active = true;
    apiFetch<CurrentUserDto>("/api/v1/auth/me")
      .then((user) => {
        if (!active) return;
        setCurrentUser({
          ...user,
          avatarUrl: user.avatarUrl ? resolveApiUrl(user.avatarUrl) : null,
        });
      })
      .catch(() => {
        if (!active) return;
        setCurrentUser(null);
      })
      .finally(() => {
        if (active) setCheckingSession(false);
      });

    return () => {
      active = false;
    };
  }, []);

  if (checkingSession)
    return (
      <MoonGate>
        <EntryStatus>正在验证会话，准备进入大堂…</EntryStatus>
      </MoonGate>
    );

  return (
    <>
      {!currentUser ? (
        <AuthGate
          onAuthenticated={(user) => {
            queryClient.clear();
            setCurrentUser({
              ...user,
              avatarUrl: user.avatarUrl ? resolveApiUrl(user.avatarUrl) : null,
            });
          }}
        />
      ) : (
        <DaydreamHostProvider
          value={{
            user: currentUser,
            openCommentDrawer: async () =>
              ({ deprecated: true, code: "DEPRECATED_COMMENT_DRAWER" }) as const,
            requestShareCard: async () => ({
              ok: false as const,
              code: "CHAT_UNAVAILABLE" as const,
            }),
          }}
        >
          <BrowserRouter>
            <Suspense
              fallback={
                <div className="flex min-h-dvh items-center justify-center bg-background p-4">
                  <Skeleton className="h-4 w-36 rounded-md" />
                </div>
              }
            >
              <Routes>
                <Route
                  path="/chat"
                  element={
                    <HostLayout>
                      <Suspense fallback={<Skeleton className="h-44" />}>
                        <ChatView />
                      </Suspense>
                    </HostLayout>
                  }
                />
                <Route
                  path="/"
                  element={
                    <HostLayout>
                      <Suspense fallback={<Skeleton className="h-44" />}>
                        <LobbyView />
                      </Suspense>
                    </HostLayout>
                  }
                />
                <Route
                  path="/feed"
                  element={
                    <HostLayout>
                      <Suspense fallback={<Skeleton className="h-44" />}>
                        <FeedView />
                      </Suspense>
                    </HostLayout>
                  }
                />
                <Route
                  path="/account"
                  element={
                    <HostLayout>
                      <Suspense fallback={<Skeleton className="h-44" />}>
                        <AccountView
                          onUserUpdated={(next) => setCurrentUser(next)}
                          onLoggedOut={() => {
                            queryClient.clear();
                            setCurrentUser(null);
                          }}
                        />
                      </Suspense>
                    </HostLayout>
                  }
                />
                <Route
                  path="/app/:slug"
                  element={
                    <Suspense
                      fallback={
                        <div className="flex min-h-dvh items-center justify-center bg-background p-4">
                          <Skeleton className="h-4 w-36 rounded-md" />
                        </div>
                      }
                    >
                      <MiniAppHostContainer />
                    </Suspense>
                  }
                />
                <Route path="*" element={<Navigate to="/" replace />} />
              </Routes>
            </Suspense>
          </BrowserRouter>
        </DaydreamHostProvider>
      )}
    </>
  );
}
