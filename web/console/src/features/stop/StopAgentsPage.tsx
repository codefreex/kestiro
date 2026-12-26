import * as React from "react";
import { Badge, Button, Card, CodeBlock, EmptyState, KillSwitch, PageHeader, Select, Tabs, useToast, type KillSwitchResult } from "@kestiro/ui";
import { History, OctagonX, Play } from "lucide-react";
import { pageItems, useAgents, useKill, useKillHistory, useKillState, useResume, type Agent, type KillEvent, type KillScope, type KillSwitchOn } from "../../api";
import { KillSwitchControl, STOP_COMMAND } from "../../app/KillSwitchControl";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { absoluteTime } from "../../lib/format";
import { sound } from "../../lib/sound";
import { plural } from "../../lib/words";
import { HoldSound, ReasonDialog, When } from "../protect/parts";
import { actorName, scopeTarget, triggerWords } from "../protect/words";

/**
 * /stop: Stop agents, made for a phone at 2 a.m. (UI-016) and the desktop alike. One large
 * hold-to-stop button for every agent, a scoped stop for one team or one agent, what is stopped
 * now with Resume (reason required), the audit of past stops, and the terminal command.
 */
export default function StopAgentsPage() {
  usePageTitle("Stop agents");
  return (
    <div className="flex w-full max-w-[640px] flex-col gap-6">
      <PageHeader title="Stop agents" description="Every agent Guard watches stops within a second. Nothing new starts until someone resumes with a reason." />
      <section aria-labelledby="stop-all-title" className="flex flex-col gap-2">
        <h2 id="stop-all-title" className="text-subheading text-text">
          Every agent
        </h2>
        <HoldSound>
          <KillSwitchControl size="lg" />
        </HoldSound>
      </section>
      <ScopedStop />
      <StoppedNow />
      <PastStops />
      <div>
        <p className="mb-1.5 text-label text-text-2">If the console cannot reach Kestiro, from a terminal on this computer:</p>
        <CodeBlock code={STOP_COMMAND} language="shell" compact label="Stop agents from the terminal" />
      </div>
    </div>
  );
}

/* ------------------------------------------------------------ one team or one agent */

function teamsOf(agents: Agent[]): string[] {
  return [...new Set(agents.map((a) => a.team).filter((t): t is string => !!t))].sort((a, b) => a.localeCompare(b));
}

function isOn(switches: KillSwitchOn[], scope: KillScope, target: string | null): boolean {
  return !!target && switches.some((s) => s.scope === scope && s.target === target);
}

/** A KillSwitch for one team or one agent (POST /guard/kill with scope and target). */
export function ScopedKillSwitch({ scope, target, label }: { scope: "team" | "agent"; target: string; label: string }) {
  const kill = useKill();
  const resume = useResume();
  const killState = useKillState();
  const toast = useToast();
  const [last, setLast] = React.useState<KillSwitchResult | null>(null);
  const engaged = isOn(killState.data?.switches ?? [], scope, target) || !!killState.data?.global_engaged;

  React.useEffect(() => {
    if (!engaged) setLast(null);
  }, [engaged]);

  return (
    <HoldSound>
      <KillSwitch
        scopeLabel={label}
        state={engaged ? "stopped" : kill.isPending ? "stopping" : "armed"}
        result={engaged ? last : null}
        onStop={async () => {
          try {
            const r = await kill.mutateAsync({ scope, target });
            const result = { stopped: r.stopped, ms: r.ms };
            setLast(result);
            sound.play("kill-switch-engaged");
            return result;
          } catch (e) {
            toast.show({
              tone: "error",
              title: `${label} may still be running`,
              description: `The stop did not reach Kestiro. Run ${STOP_COMMAND} in a terminal to stop every agent now.`,
            });
            throw e;
          }
        }}
        onResume={
          killState.data?.global_engaged
            ? undefined
            : async (reason) => {
                await resume.mutateAsync({ scope, target, reason });
                setLast(null);
                toast.show({ tone: "success", title: `Resumed ${label}`, description: "Your reason was written to the audit log." });
              }
        }
      />
    </HoldSound>
  );
}

function ScopedStop() {
  const agentsQ = useAgents({ limit: 200 });
  const agents = agentsQ.data ? pageItems(agentsQ.data) : undefined;
  const [tab, setTab] = React.useState<"team" | "agent">("agent");
  const [team, setTeam] = React.useState<string | null>(null);
  const [agentId, setAgentId] = React.useState<string | null>(null);

  return (
    <section aria-labelledby="stop-some-title" className="flex flex-col gap-2">
      <h2 id="stop-some-title" className="text-subheading text-text">
        One team or one agent
      </h2>
      <QueryState
        query={{ ...agentsQ, data: agents }}
        loadingLabel="Loading agents"
        errorTitle="Could not load agents"
        what="agents"
        isEmpty={(xs) => xs.length === 0}
        empty={<p className="text-body-sm text-text-2">No agents have been seen yet, so there is nothing to stop one by one.</p>}
      >
        {(xs) => {
          const teams = teamsOf(xs);
          const agent = xs.find((a) => a.id === agentId);
          return (
            <Card className="flex flex-col gap-3">
              <Tabs
                aria-label="What to stop"
                variant="segmented"
                value={tab}
                onValueChange={(v) => setTab(v)}
                items={[
                  {
                    value: "agent",
                    label: "One agent",
                    content: (
                      <div className="flex flex-col gap-3 pt-2">
                        <Select
                          aria-label="Agent to stop"
                          placeholder="Choose an agent"
                          value={agentId}
                          onValueChange={setAgentId}
                          options={xs.map((a) => ({ value: a.id, label: a.name, description: a.team ? `Team ${a.team}` : undefined, group: a.team }))}
                        />
                        {agent ? <ScopedKillSwitch scope="agent" target={agent.id} label={agent.name} /> : null}
                      </div>
                    ),
                  },
                  {
                    value: "team",
                    label: "A team",
                    disabled: teams.length === 0,
                    content: (
                      <div className="flex flex-col gap-3 pt-2">
                        <Select aria-label="Team to stop" placeholder="Choose a team" value={team} onValueChange={setTeam} options={teams.map((t) => ({ value: t, label: t, description: plural(xs.filter((a) => a.team === t).length, "agent") }))} />
                        {team ? <ScopedKillSwitch scope="team" target={team} label={`team ${team}`} /> : null}
                      </div>
                    ),
                  },
                ]}
              />
              {teams.length === 0 ? <p className="text-label font-normal text-text-2">No agent has a team yet, so stopping by team is not available.</p> : null}
            </Card>
          );
        }}
      </QueryState>
    </section>
  );
}

/* ------------------------------------------------------------ stopped now */

function StoppedNow() {
  const kill = useKillState();
  const resume = useResume();
  const toast = useToast();
  const [resuming, setResuming] = React.useState<KillSwitchOn | null>(null);
  const switches = kill.data?.switches ?? [];
  if (switches.length === 0) return null;
  return (
    <section aria-labelledby="stopped-now" className="flex flex-col gap-2">
      <h2 id="stopped-now" className="text-subheading text-text">
        Stopped now
      </h2>
      <ul className="flex flex-col gap-2">
        {switches.map((s) => {
          const what = scopeTarget(s.scope, s.target, s.target_label);
          return (
            <li key={`${s.scope}-${s.target ?? "all"}`} className="flex flex-wrap items-start gap-3 rounded-panel border border-danger-border bg-danger-bg px-3 py-2.5">
              <OctagonX aria-hidden className="mt-0.5 size-4 shrink-0 text-critical" />
              <div className="min-w-0 flex-1">
                <p className="text-body-sm font-semibold text-text">{what}</p>
                <p className="text-label font-normal text-text-2">
                  {plural(s.stopped_agents, "agent")} stopped by {actorName(s.engaged_by)}
                  {s.trigger ? ` ${triggerWords[s.trigger]}` : ""} · <When iso={s.engaged_at} />
                </p>
                {s.reason ? <p className="text-label font-normal text-text-2">“{s.reason}”</p> : null}
              </div>
              <Button size="sm" icon={<Play aria-hidden />} onClick={() => setResuming(s)}>
                Resume
              </Button>
            </li>
          );
        })}
      </ul>
      <ReasonDialog
        open={!!resuming}
        onOpenChange={(o) => !o && setResuming(null)}
        title={resuming ? `Resume ${scopeTarget(resuming.scope, resuming.target, resuming.target_label).toLowerCase()}?` : "Resume"}
        description="Agents can act again. Actions canceled by the stop are not repeated. Your reason goes to the audit log."
        confirmLabel="Resume"
        confirmingLabel="Resuming…"
        onConfirm={async (reason) => {
          if (!resuming) return;
          await resume.mutateAsync({ scope: resuming.scope, target: resuming.target, reason });
          toast.show({ tone: "success", title: `Resumed ${scopeTarget(resuming.scope, resuming.target, resuming.target_label).toLowerCase()}`, description: "Your reason was written to the audit log." });
        }}
      />
    </section>
  );
}

/* ------------------------------------------------------------ audit of past stops */

function PastStopRow({ e }: { e: KillEvent }) {
  return (
    <li className="flex flex-col gap-0.5 border-b border-border-1 py-2.5 last:border-b-0">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-body-sm font-semibold text-text">{scopeTarget(e.scope, e.target, e.target_label)}</span>
        {e.resumed_at ? <Badge tone="outline">Resumed</Badge> : <Badge tone="critical" icon={<OctagonX aria-hidden />}>Still stopped</Badge>}
      </div>
      <p className="text-label font-normal text-text-2">
        Stopped by {actorName(e.engaged_by)}
        {e.trigger ? ` ${triggerWords[e.trigger]}` : ""} · {absoluteTime(e.engaged_at)} · {plural(e.stopped_agents, "agent")}
        {e.ms !== undefined ? ` in ${(e.ms / 1000).toFixed(1)} s` : ""}
      </p>
      {e.reason ? <p className="text-label font-normal text-text-2">Why: “{e.reason}”</p> : null}
      {e.resumed_at ? (
        <p className="text-label font-normal text-text-2">
          Resumed by {actorName(e.resumed_by)} · {absoluteTime(e.resumed_at)}
          {e.resume_reason ? ` · “${e.resume_reason}”` : ""}
        </p>
      ) : null}
    </li>
  );
}

function PastStops() {
  const q = useKillHistory({ limit: 20 });
  const items = q.data ? pageItems(q.data) : undefined;
  return (
    <section aria-labelledby="past-stops" className="flex flex-col gap-2">
      <h2 id="past-stops" className="text-subheading text-text">
        Past stops
      </h2>
      <QueryState
        query={{ ...q, data: items }}
        loadingLabel="Loading past stops"
        errorTitle="Could not load past stops"
        what="the stop history"
        isEmpty={(xs) => xs.length === 0}
        empty={<EmptyState level={3} icon={<History />} title="No stops yet" description="Every stop, from here, the terminal, Slack or a phone, is listed with who did it, why, and who resumed." />}
      >
        {(xs) => (
          <Card padding="sm">
            <ul aria-label="Past stops">
              {xs.map((e) => (
                <PastStopRow key={e.id} e={e} />
              ))}
            </ul>
            {q.hasNextPage ? (
              <Button variant="ghost" className="mt-2" loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
                Show older stops
              </Button>
            ) : null}
          </Card>
        )}
      </QueryState>
    </section>
  );
}
