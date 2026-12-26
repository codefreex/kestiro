import * as React from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router";
import "./app.css";
import { createQueryClient } from "./api";
import { AppProviders, AppRoutes } from "./app/App";
import { installSoundUnlock } from "./lib/sound";

/** Router basename from <base href> (rewritten by the Go server if it serves under a prefix). */
function basename(): string {
  const p = new URL(document.baseURI).pathname.replace(/\/+$/, "");
  return p || "/";
}

installSoundUnlock();
const queryClient = createQueryClient();

createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <AppProviders queryClient={queryClient}>
      <BrowserRouter basename={basename()}>
        <AppRoutes />
      </BrowserRouter>
    </AppProviders>
  </React.StrictMode>,
);
