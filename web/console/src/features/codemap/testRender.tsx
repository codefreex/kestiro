// Test helper: the app's providers without importing the app shell or route table, so these
// tests stay independent of pages other work is changing. Mirrors AppProviders in app/App.tsx.
import * as React from "react";
import { render } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { QueryClientProvider } from "@tanstack/react-query";
import { ShortcutProvider, ThemeProvider, ToastProvider, TooltipProvider } from "@kestiro/ui";
import { createQueryClient } from "../../api/queryClient";

export function renderWithProviders(ui: React.ReactElement, { path = "/", theme = "dark" }: { path?: string; theme?: "dark" | "light" } = {}) {
  window.localStorage.setItem("kestiro.theme", theme);
  const qc = createQueryClient();
  qc.setDefaultOptions({ queries: { ...qc.getDefaultOptions().queries, retry: false, refetchInterval: false, refetchOnWindowFocus: false, staleTime: 0 } });
  return render(
    <ThemeProvider>
      <QueryClientProvider client={qc}>
        <ShortcutProvider>
          <TooltipProvider>
            <ToastProvider>
              <MemoryRouter initialEntries={[path]}>
                {/* The shell puts every page in <main>; so do the tests. */}
                <main>{ui}</main>
              </MemoryRouter>
            </ToastProvider>
          </TooltipProvider>
        </ShortcutProvider>
      </QueryClientProvider>
    </ThemeProvider>,
  );
}

export { expectNoAxeViolations } from "./testAxe";
