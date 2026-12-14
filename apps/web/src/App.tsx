import type { CurrentUserDto } from "@daydream/contracts";
import { DaydreamHostProvider, apiFetch, onSessionReset, resolveApiUrl } from "@daydream/sdk/host";
import { DaydreamBrandIcon, Skeleton, ThemeProvider, Toaster, guestTheme } from "@daydream/ui";
import { useQueryClient } from "@tanstack/react-query";
import { Suspense, lazy, useEffect, useState } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router";
import { AccountView } from "./shell/AccountView.js";
import { AuthGate } from "./shell/AuthGate.js";
import { FeedView } from "./shell/FeedView.js";
import { HostLayout } from "./shell/HostLayout.js";
import { LobbyView } from "./shell/LobbyView.js";
import { MiniAppHostContainer } from "./shell/MiniAppHostContainer.js";
import { useShellStore } from "./shell/store.js";

const ChatView = lazy(() => import("./chat/ChatView.js"));
export function App() {
  const theme = useShellStore((s) => s.theme);
  return (
    <ThemeProvider theme={guestTheme(theme)}>
      <Session />
      <Toaster />
    </ThemeProvider>
  );
}
function Session() {
  const [currentUser, setCurrentUser] = useState<CurrentUserDto | null>(null);
  const [checkingSession, setCheckingSession] = useState(true);
  const queryClient = useQueryClient();

  useEffect(
    () =>
      onSessionReset(() => {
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

  if (checkingSession) {
    return (
      <div className="flex min-h-dvh flex-col items-center justify-center gap-3 bg-background p-4">
        <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-primary text-primary-foreground">
          <DaydreamBrandIcon size={20} />
        </div>
        <Skeleton className="h-4 w-36 rounded-md" />
      </div>
    );
  }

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
                    <LobbyView />
                  </HostLayout>
                }
              />
              <Route
                path="/feed"
                element={
                  <HostLayout>
                    <FeedView />
                  </HostLayout>
                }
              />
              <Route
                path="/account"
                element={
                  <HostLayout>
                    <AccountView
                      onUserUpdated={(next) => setCurrentUser(next)}
                      onLoggedOut={() => {
                        queryClient.clear();
                        setCurrentUser(null);
                      }}
                    />
                  </HostLayout>
                }
              />
              <Route path="/app/:slug" element={<MiniAppHostContainer />} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </BrowserRouter>
        </DaydreamHostProvider>
      )}
    </>
  );
}
