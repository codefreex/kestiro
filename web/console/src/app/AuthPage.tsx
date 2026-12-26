import * as React from "react";
import { useNavigate } from "react-router";
import { useQueryClient } from "@tanstack/react-query";
import { LoadingState } from "@kestiro/ui";
import { endpoints, isApiError } from "../api";
import { AuthRequiredScreen, FullScreen, NotRunningScreen } from "./ConnectionGate";

/** Reads the one-time token from the URL fragment once and removes it from the address bar. */
export function takeTokenFromLocation(loc: Pick<Location, "hash" | "pathname" | "search"> = window.location): string | null {
  const params = new URLSearchParams(loc.hash.replace(/^#/, ""));
  const token = params.get("token");
  if (token) {
    try {
      window.history.replaceState(window.history.state, "", `${loc.pathname}${loc.search}`);
    } catch {
      /* history unavailable: the token is single use anyway */
    }
  }
  return token;
}

type Phase = { kind: "working" } | { kind: "no-token" } | { kind: "rejected" } | { kind: "unreachable" };

/**
 * /auth: the page `kestiro ui` links to (`/auth#token=...`). Exchanges the token for a session
 * cookie (POST /auth/session), then opens Findings, the default view.
 */
export default function AuthPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [phase, setPhase] = React.useState<Phase>({ kind: "working" });
  const started = React.useRef(false);

  React.useEffect(() => {
    if (started.current) return;
    started.current = true;
    const token = takeTokenFromLocation();
    if (!token) {
      setPhase({ kind: "no-token" });
      return;
    }
    endpoints.auth
      .createSession(token)
      .then(async () => {
        await qc.invalidateQueries();
        navigate("/", { replace: true });
      })
      .catch((e: unknown) => {
        if (isApiError(e) && e.kind === "unreachable") setPhase({ kind: "unreachable" });
        else setPhase({ kind: "rejected" });
      });
  }, [navigate, qc]);

  if (phase.kind === "no-token") return <AuthRequiredScreen />;
  if (phase.kind === "rejected")
    return <AuthRequiredScreen reason="That link has expired or was already used. Each link works once. Run the command below for a new one." />;
  if (phase.kind === "unreachable") return <NotRunningScreen />;
  return (
    <FullScreen label="Opening Kestiro">
      <LoadingState loading label="Opening Kestiro" />
    </FullScreen>
  );
}
