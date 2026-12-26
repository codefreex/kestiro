import * as React from "react";
import { Link } from "react-router";
import { KillSwitch, StopAgentsButton, useToast, type KillSwitchResult } from "@kestiro/ui";
import { useKill, useKillState, useResume, useStatus } from "../api";
import { relativeTime } from "../lib/format";
import { sound } from "../lib/sound";
import { actorName, triggerWords } from "../features/protect/words";
import { STOP_PATH } from "./routeMeta";

export const STOP_COMMAND = "kestiro guard kill --all";

/** Stop and resume for every agent, wired to the local API. Shared by the shell control and the big switch. */
function useGlobalStop() {
  const kill = useKill();
  const resume = useResume();
  const killState = useKillState();
  const status = useStatus();
  const toast = useToast();
  const [last, setLast] = React.useState<KillSwitchResult | null>(null);

  const state = killState.data ?? status.data?.kill;
  const engaged = state?.global_engaged ?? false;

  React.useEffect(() => {
    if (!engaged) setLast(null);
  }, [engaged]);

  const onStop = React.useCallback(async (): Promise<KillSwitchResult> => {
    try {
      const r = await kill.mutateAsync({ scope: "global" });
      const result = { stopped: r.stopped, ms: r.ms };
      setLast(result);
      sound.play("kill-switch-engaged");
      return result;
    } catch (e) {
      toast.show({
        tone: "error",
        title: "Agents may still be running",
        description: `The stop did not reach Kestiro. Run ${STOP_COMMAND} in a terminal to stop every agent now.`,
      });
      throw e;
    }
  }, [kill, toast]);

  const onResume = React.useCallback(
    async (reason: string) => {
      await resume.mutateAsync({ scope: "global", reason });
      setLast(null);
      toast.show({ tone: "success", title: "Resumed agents", description: "Your reason was written to the audit log." });
    },
    [resume, toast],
  );

  const global = state?.switches.find((w) => w.scope === "global");
  const stoppedBy = global
    ? `Stopped by ${actorName(global.engaged_by) || "someone"}${global.trigger ? ` ${triggerWords[global.trigger]}` : ""}, ${relativeTime(global.engaged_at)}.`
    : undefined;

  return {
    onStop,
    onResume,
    state: (engaged ? "stopped" : kill.isPending ? "stopping" : "armed") as "stopped" | "stopping" | "armed",
    // The time is known only for a stop made here; a stop from elsewhere shows "Agents stopped".
    result: engaged ? last : null,
    stoppedBy,
  };
}

/**
 * The large kill switch for every agent: on the Stop agents page and in the command menu's
 * "Stop every agent?" dialog. Hold 1 second; calls POST /guard/kill with global scope; shows the
 * server's state, so a stop from the terminal, Slack or a phone shows here too.
 */
export function KillSwitchControl({ size = "md", compact }: { size?: "md" | "lg"; compact?: boolean }) {
  const s = useGlobalStop();
  return <KillSwitch scopeLabel="agents" size={size} compact={compact} onStop={s.onStop} onResume={s.onResume} state={s.state} result={s.result} />;
}

/**
 * The compact Stop agents control in the shell: the top bar on desktop and tablet, the middle
 * of the phone bottom bar. Same API and state as the big switch; hold 1 second or hold
 * Ctrl Shift full stop from any page.
 */
export function ShellStopAgents() {
  const s = useGlobalStop();
  return (
    <StopAgentsButton
      onStop={s.onStop}
      onResume={s.onResume}
      state={s.state}
      result={s.result}
      stoppedBy={s.stoppedBy}
      stopPageHref={STOP_PATH}
      command={STOP_COMMAND}
      onHoldStart={() => sound.play("kill-switch-hold")}
      renderLink={({ href, className, children, onClick }) => (
        <Link to={href} className={className} onClick={onClick}>
          {children}
        </Link>
      )}
    />
  );
}
