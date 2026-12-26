import * as React from "react";
import { Link, useParams } from "react-router";
import { Badge, Banner, Card, EmptyState, EnvironmentBadge, PageHeader, RadioGroup, useToast } from "@kestiro/ui";
import { ListTree } from "lucide-react";
import { pageItems, useAgent, useGuardSessions, useKillState, usePolicy, useSetAgentMode, type Agent } from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { environmentLabels } from "../../lib/automation";
import { absoluteTime, count, usd } from "../../lib/format";
import { plural } from "../../lib/words";
import { BackLink, Detail, Details, ReasonDialog, When } from "../protect/parts";
import { agentKindWords, modeWords } from "../protect/words";
import { ScopedKillSwitch } from "../stop/StopAgentsPage";
import { AgentStatus, ModeBadge } from "./AgentList";
import { blockedCount } from "./Sessions";

export function AgentDetail() {
  const { id } = useParams();
  const q = useAgent(id);
  usePageTitle(q.data?.name ?? "Agent");
  return (
    <div className="flex flex-col gap-4">
      <BackLink to="/agents">All agents</BackLink>
      <QueryState query={q} loadingLabel="Loading the agent" errorTitle="Could not load this agent" what="this agent">
        {(a) => <AgentView agent={a} />}
      </QueryState>
    </div>
  );
}

function AgentView({ agent: a }: { agent: Agent }) {
  return (
    <>
      <PageHeader
        title={a.name}
        description={`${agentKindWords[a.kind]}${a.tool ? ` · ${a.tool}` : ""}${a.team ? ` · Team ${a.team}` : ""}`}
        meta={
          <span className="inline-flex flex-wrap items-center gap-2">
            <AgentStatus agent={a} />
            <ModeBadge mode={a.mode} />
            {a.environment ? <EnvironmentBadge environment={environmentLabels[a.environment]} production={a.environment === "production"} /> : null}
          </span>
        }
      />
      {!a.guarded ? (
        <Banner tone="warn" title="This agent's calls do not go through Guard">
          Kestiro has seen it, but nothing is checked or recorded until its hooks are installed. Run kestiro guard hooks install on the machine it runs on.
        </Banner>
      ) : null}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="flex min-w-0 flex-col gap-4">
          <ModeCard agent={a} />
          <RecentSessions agent={a} />
        </div>
        <div className="flex min-w-0 flex-col gap-4">
          <StopCard agent={a} />
          <Card as="section" aria-labelledby="agent-details" className="flex flex-col gap-3">
            <h2 id="agent-details" className="text-subheading text-text">
              Details
            </h2>
            <Details>
              {a.owner ? <Detail term="Owner">{a.owner}</Detail> : null}
              <Detail term="Calls, last 24 h">{count(a.calls_24h) || "None"}</Detail>
              <Detail term="Blocked, last 24 h">{count(a.blocked_24h) || "None"}</Detail>
              {a.cost_usd_24h !== undefined ? <Detail term="Model cost, 24 h">{usd(a.cost_usd_24h)}</Detail> : null}
              <Detail term="Policy">
                {a.kind === "coding_tool" ? (
                  // Coding agents are checked by Guard's built-in rules, not by a policy file.
                  "Built-in rules for coding agents"
                ) : a.policy_id ? (
                  <Link to={`/agents/policies/${encodeURIComponent(a.policy_id)}`} className="text-link underline-offset-2 hover:underline">
                    {a.policy_version ? `Version ${a.policy_version}` : "Open the policy"}
                  </Link>
                ) : (
                  "The global policy"
                )}
              </Detail>
              <Detail term="Agent hooks">{a.hooks_installed ? "Installed" : "Not installed"}</Detail>
              <Detail term="Last seen">{a.last_seen_at ? <When iso={a.last_seen_at} /> : "Never"}</Detail>
              <Detail term="First seen">{absoluteTime(a.created_at)}</Detail>
            </Details>
          </Card>
        </div>
      </div>
    </>
  );
}

function StopCard({ agent: a }: { agent: Agent }) {
  const kill = useKillState();
  return (
    <Card as="section" aria-labelledby="stop-agent" className="flex flex-col gap-2">
      <h2 id="stop-agent" className="text-subheading text-text">
        Stop this agent
      </h2>
      <p className="text-body-sm text-text-2">Guard refuses its next call within a second. Other agents keep running.</p>
      <ScopedKillSwitch scope="agent" target={a.id} label={a.name} />
      {kill.data?.global_engaged ? <p className="text-label font-normal text-text-2">Every agent is stopped right now. Resume them from Stop agents.</p> : null}
    </Card>
  );
}

function ModeCard({ agent: a }: { agent: Agent }) {
  const setMode = useSetAgentMode();
  // Coding agents run on built-in rules: there is no policy to sign, so nothing to warn about.
  const coding = a.kind === "coding_tool";
  const policy = usePolicy(coding ? undefined : a.policy_id);
  const toast = useToast();
  const [pending, setPending] = React.useState<Agent["mode"] | null>(null);
  const unsigned = !coding && policy.data ? !policy.data.signed : false;

  return (
    <Card as="section" aria-labelledby="agent-mode" className="flex flex-col gap-3">
      <h2 id="agent-mode" className="text-subheading text-text">
        Mode
      </h2>
      <RadioGroup
        aria-label="Mode"
        value={a.mode}
        onValueChange={(v) => {
          if (v !== a.mode) setPending(v);
        }}
        options={(["monitor", "enforce"] as const).map((m) => ({
          value: m,
          label: modeWords[m].label,
          description:
            m === "enforce" && unsigned ? `${modeWords[m].description} Its policy is not signed yet, so the agent stays in monitor mode (nothing is blocked) until someone signs it.` : modeWords[m].description,
        }))}
      />
      {unsigned && a.policy_id && !coding ? (
        <p className="text-label font-normal text-text-2">
          A policy that is not signed runs in monitor mode only.{" "}
          <Link to={`/agents/policies/${encodeURIComponent(a.policy_id)}`} className="font-semibold text-link underline-offset-2 hover:underline">
            Review and sign the policy
          </Link>
        </p>
      ) : null}
      <ReasonDialog
        open={pending !== null}
        onOpenChange={(o) => !o && setPending(null)}
        title={pending ? `Switch ${a.name} to ${modeWords[pending].label.toLowerCase()}?` : "Switch mode"}
        description={pending ? modeWords[pending].description : undefined}
        confirmLabel={pending ? `Switch to ${modeWords[pending].label.toLowerCase()}` : "Switch"}
        confirmingLabel="Switching…"
        tone={pending === "monitor" ? "danger" : "primary"}
        onConfirm={async (reason) => {
          if (!pending) return;
          await setMode.mutateAsync({ id: a.id, mode: pending, reason });
          toast.show({ tone: "success", title: `${a.name} is in ${modeWords[pending].label.toLowerCase()} mode`, description: "Your reason was written to the audit log." });
        }}
      >
        {pending === "monitor" ? (
          <Banner tone="warn" className="mb-3">
            {`In monitor mode Guard blocks nothing for this agent. Calls ${coding ? "the built-in rules deny" : "the policy denies"} still run.`}
          </Banner>
        ) : null}
      </ReasonDialog>
    </Card>
  );
}

function RecentSessions({ agent: a }: { agent: Agent }) {
  const q = useGuardSessions({ agent: a.id, limit: 10 });
  const items = q.data ? pageItems(q.data) : undefined;
  return (
    <Card as="section" aria-labelledby="agent-sessions" className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="agent-sessions" className="text-subheading text-text">
          Recent sessions
        </h2>
        <Link to={`/agents/sessions?agent=${encodeURIComponent(a.id)}`} className="text-label font-semibold text-link underline-offset-2 hover:underline">
          All sessions of {a.name}
        </Link>
      </div>
      <QueryState
        query={{ ...q, data: items }}
        loadingLabel="Loading sessions"
        errorTitle="Could not load sessions"
        what="sessions"
        isEmpty={(xs) => xs.length === 0}
        empty={<EmptyState framed={false} level={3} icon={<ListTree />} title="No sessions yet" description="Each run of the agent is a session. Every action it takes is recorded here with Guard's decision." />}
      >
        {(xs) => (
          <ul aria-label={`Sessions of ${a.name}`}>
            {xs.map((s) => {
              const blocked = blockedCount(s.decisions);
              return (
                <li key={s.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-border-1 py-2 last:border-b-0">
                  <Link to={`/agents/sessions/${encodeURIComponent(s.id)}`} className="text-body-sm font-medium text-text underline-offset-2 hover:underline">
                    <When iso={s.started_at} />
                  </Link>
                  <span className="text-label font-normal text-text-2">
                    {plural(s.calls, "call")} · {blocked > 0 ? `${count(blocked)} blocked` : "nothing blocked"} · {usd(s.cost_usd)}
                  </span>
                  {s.changed_data ? <Badge tone="outline">Changed data</Badge> : null}
                </li>
              );
            })}
          </ul>
        )}
      </QueryState>
    </Card>
  );
}
