import * as React from "react";
import { useQueryClient } from "@tanstack/react-query";
import { RotateCw } from "lucide-react";
import { AuthFrame, Button, CodeBlock, GlyphLinkLost, KestiroLogo, LoadingState, ThemeToggle, useOnlineStatus } from "@kestiro/ui";
import { endpoints, qk, useConnection, useStatus } from "../api";
import { usePageTitle } from "../components/usePageTitle";
import { STOP_COMMAND } from "./KillSwitchControl";

/** Centered single-panel frame for the screens shown instead of the app. */
export function FullScreen({ children, label }: { children: React.ReactNode; label: string }) {
  return (
    <main aria-label={label} className="flex min-h-dvh w-full items-center justify-center bg-bg px-4 py-10 text-text">
      <div className="flex w-full max-w-[560px] flex-col items-center gap-5 text-center">
        <KestiroLogo variant="lockup" size={26} />
        {children}
      </div>
    </main>
  );
}

/** Seconds between automatic checks while Kestiro is not answering. */
export const RETRY_SECONDS = 3;

/** Kestiro (`kestiro ui`) is not answering. Retries by itself every 3 seconds. */
export function NotRunningScreen() {
  usePageTitle("Kestiro is not running");
  const qc = useQueryClient();
  const online = useOnlineStatus();
  const [checking, setChecking] = React.useState(false);
  const [attempt, setAttempt] = React.useState(0);
  const [secondsLeft, setSecondsLeft] = React.useState(RETRY_SECONDS);
  const check = React.useCallback(async () => {
    setChecking(true);
    setAttempt((a) => a + 1);
    setSecondsLeft(RETRY_SECONDS);
    try {
      await qc.fetchQuery({ queryKey: qk.status(), queryFn: ({ signal }) => endpoints.status.get({ signal }), staleTime: 0 });
    } catch {
      /* still not running; the screen stays */
    } finally {
      setChecking(false);
    }
  }, [qc]);
  // One ticker drives both the countdown the glyph drains and the automatic retry.
  React.useEffect(() => {
    const id = window.setInterval(() => setSecondsLeft((s) => Math.max(0, s - 1)), 1000);
    return () => window.clearInterval(id);
  }, []);
  React.useEffect(() => {
    if (secondsLeft === 0 && !checking) void check();
  }, [secondsLeft, checking, check]);
  return (
    <FullScreen label="Kestiro is not running">
      <div className="flex flex-col items-center gap-1">
        <GlyphLinkLost reconnecting attempt={attempt} retryInMs={secondsLeft * 1000} retryTotalMs={RETRY_SECONDS * 1000} size={64} />
        <p className="text-label text-text-2" data-testid="retry-countdown">
          {checking || secondsLeft === 0 ? "Checking…" : `Trying again in ${secondsLeft} s`}
        </p>
      </div>
      <div className="flex flex-col items-center gap-2">
        <h1 className="font-display text-title">Kestiro is not running</h1>
        <p className="max-w-[460px] text-body text-text-2">
          This console talks to Kestiro on this computer, and it is not answering. Start it in a terminal; this page reconnects by itself.
        </p>
        {!online ? <p className="text-body-sm text-text-2">Your computer also looks offline. Kestiro itself does not need the internet.</p> : null}
      </div>
      <div className="w-full max-w-[420px] text-left">
        <CodeBlock code="kestiro ui" language="shell" compact label="Start Kestiro" />
      </div>
      <Button icon={<RotateCw aria-hidden />} onClick={() => void check()} loading={checking} loadingLabel="Checking…">
        Check again
      </Button>
      <div className="w-full max-w-[420px] text-left">
        <p className="mb-1.5 text-label text-text-2">Need to stop your agents right now? Run:</p>
        <CodeBlock code={STOP_COMMAND} language="shell" compact label="Stop agents from the terminal" />
      </div>
    </FullScreen>
  );
}

/** No valid session: the person has to open the one-time link `kestiro ui` printed. */
export function AuthRequiredScreen({ reason }: { reason?: string }) {
  usePageTitle("Open the link from kestiro ui");
  return (
    <AuthFrame
      title="Open the link from kestiro ui"
      description={
        reason ??
        "For your safety, this console only opens from the one-time link Kestiro prints in your terminal. Run the command below and open the link it shows."
      }
      logo={<KestiroLogo variant="lockup" size={26} />}
      actions={<ThemeToggle />}
    >
      <CodeBlock code="kestiro ui" language="shell" compact label="Get a new link" />
      <p className="text-center text-body-sm text-text-2">Each link works once and for 10 minutes. Opening the console this way keeps other programs and websites from using it.</p>
    </AuthFrame>
  );
}

/**
 * Shows the app only while Kestiro answers and the session is valid. Until the first answer it
 * shows nothing for 250 ms, then a loading state.
 */
export function ConnectionGate({ children }: { children: React.ReactNode }) {
  const conn = useConnection();
  const status = useStatus();
  if (conn.api === "unreachable") return <NotRunningScreen />;
  if (conn.api === "unauthorized") return <AuthRequiredScreen />;
  if (conn.api === "unknown" && status.isPending) {
    return (
      <FullScreen label="Connecting to Kestiro">
        <LoadingState loading label="Connecting to Kestiro" />
      </FullScreen>
    );
  }
  return <>{children}</>;
}
