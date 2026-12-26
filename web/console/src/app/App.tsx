import * as React from "react";
import { QueryClientProvider, type QueryClient } from "@tanstack/react-query";
import { Navigate, Route, Routes } from "react-router";
import { LoadingState, ShortcutProvider, ThemeProvider, ToastProvider, TooltipProvider } from "@kestiro/ui";
import { usePreferences } from "../api";
import { sound } from "../lib/sound";
import AuthPage from "./AuthPage";
import { ConnectionGate } from "./ConnectionGate";
import { DeviceConfirmHost } from "./DeviceConfirm";
import NotFoundPage from "./NotFoundPage";
import { HOME_PATH, routeMeta } from "./routeMeta";
import { lazyPage } from "./routes";
import { Shell } from "./Shell";
import StopAgentsPage from "./StopAgentsPage";

/** Providers every page needs. Tests wrap their renders in this with their own QueryClient. */
export function AppProviders({ queryClient, children }: { queryClient: QueryClient; children: React.ReactNode }) {
  return (
    <ThemeProvider>
      <QueryClientProvider client={queryClient}>
        <ShortcutProvider>
          <TooltipProvider>
            <ToastProvider>
              {children}
              <DeviceConfirmHost />
            </ToastProvider>
          </TooltipProvider>
        </ShortcutProvider>
      </QueryClientProvider>
    </ThemeProvider>
  );
}

/** Applies the saved sound preference once it loads (the local copy applies before that). */
function PreferencesSync() {
  const prefs = usePreferences();
  const applied = React.useRef(false);
  React.useEffect(() => {
    if (prefs.data && !applied.current) {
      applied.current = true;
      sound.setEnabled(prefs.data.sound_enabled);
    }
  }, [prefs.data]);
  return null;
}

function PageFallback() {
  return <LoadingState loading label="Loading the page" variant="skeleton" />;
}

function Page({ id }: { id: (typeof routeMeta)[number]["id"] }) {
  const C = lazyPage(id);
  return (
    <React.Suspense fallback={<PageFallback />}>
      <C />
    </React.Suspense>
  );
}

/** The route tree. Put it inside a router (BrowserRouter in main.tsx, MemoryRouter in tests). */
export function AppRoutes() {
  return (
    <Routes>
      <Route path="auth" element={<AuthPage />} />
      <Route
        element={
          <ConnectionGate>
            <PreferencesSync />
            <Shell />
          </ConnectionGate>
        }
      >
        <Route index element={<Navigate to={HOME_PATH} replace />} />
        {routeMeta.map((r) => (
          <Route key={r.id} path={`${r.path}/*`} element={<Page id={r.id} />} />
        ))}
        <Route path="stop" element={<StopAgentsPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}
