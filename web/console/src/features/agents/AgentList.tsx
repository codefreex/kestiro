import * as React from "react";
import { Link, useNavigate } from "react-router";
import { Badge, Button, DataTable, EmptyState, Field, Input, Select, StatusPill, useMediaQuery, type DataTableColumn } from "@kestiro/ui";
import { Bot, ShieldCheck, ShieldOff } from "lucide-react";
import { pageItems, pageTotal, useAgents, type Agent, type AgentStatus } from "../../api";
import { QueryState } from "../../components/States";
import { count, usd } from "../../lib/format";
import { plural } from "../../lib/words";
import { When } from "../protect/parts";
import { agentKindWords, modeWords } from "../protect/words";

export const agentStatusPill: Record<AgentStatus, { status: "live" | "idle" | "stopped"; label: string }> = {
  live: { status: "live", label: "Live" },
  idle: { status: "idle", label: "Idle" },
  stopped: { status: "stopped", label: "Stopped" },
  offline: { status: "idle", label: "Offline" },
};

export function AgentStatus({ agent }: { agent: Agent }) {
  const p = agentStatusPill[agent.status];
  return <StatusPill status={p.status}>{agent.stopped_by_kill ? "Stopped by the kill switch" : p.label}</StatusPill>;
}

export function ModeBadge({ mode }: { mode: Agent["mode"] }) {
  return (
    <Badge tone={mode === "enforce" ? "verified" : "outline"} icon={mode === "enforce" ? <ShieldCheck aria-hidden /> : <ShieldOff aria-hidden />}>
      {modeWords[mode].label}
    </Badge>
  );
}

function useDebounced<T>(value: T, ms = 300): T {
  const [v, setV] = React.useState(value);
  React.useEffect(() => {
    const t = window.setTimeout(() => setV(value), ms);
    return () => window.clearTimeout(t);
  }, [value, ms]);
  return v;
}

const statusOptions = [
  { value: "all", label: "Every status" },
  { value: "live", label: "Live" },
  { value: "idle", label: "Idle" },
  { value: "stopped", label: "Stopped" },
  { value: "offline", label: "Offline" },
] as const;

const columns: DataTableColumn<Agent>[] = [
  {
    id: "name",
    header: "Agent",
    sortValue: (a) => a.name,
    cell: (a) => (
      <div className="min-w-0 truncate">
        <Link to={`/agents/${encodeURIComponent(a.id)}`} className="font-medium text-text underline-offset-2 hover:underline">
          {a.name}
        </Link>
        <span className="text-label font-normal text-text-2">
          {" · "}
          {agentKindWords[a.kind]}
          {a.team ? ` · Team ${a.team}` : ""}
        </span>
      </div>
    ),
  },
  { id: "status", header: "Status", width: 150, sortValue: (a) => a.status, cell: (a) => <AgentStatus agent={a} /> },
  { id: "mode", header: "Mode", width: 110, sortValue: (a) => a.mode, cell: (a) => <ModeBadge mode={a.mode} /> },
  {
    id: "guarded",
    header: "Guard",
    width: 120,
    sortValue: (a) => (a.guarded ? 1 : 0),
    cell: (a) => (a.guarded ? "Through Guard" : <span className="font-semibold text-text">Not guarded</span>),
  },
  { id: "calls", header: "Calls, 24 h", width: 100, align: "right", sortValue: (a) => a.calls_24h ?? -1, cell: (a) => count(a.calls_24h) || "—" },
  { id: "blocked", header: "Blocked, 24 h", width: 110, align: "right", sortValue: (a) => a.blocked_24h ?? -1, cell: (a) => count(a.blocked_24h) || "—" },
  { id: "cost", header: "Cost, 24 h", width: 100, align: "right", sortValue: (a) => a.cost_usd_24h ?? -1, cell: (a) => usd(a.cost_usd_24h) || "—" },
  { id: "seen", header: "Last seen", width: 120, sortValue: (a) => a.last_seen_at ?? "", cell: (a) => (a.last_seen_at ? <When iso={a.last_seen_at} /> : "Never") },
];

function AgentCard({ agent: a }: { agent: Agent }) {
  return (
    <li className="flex flex-col gap-1.5 rounded-panel border border-border-1 bg-card px-3 py-2.5">
      <div className="flex flex-wrap items-center gap-2">
        <Link to={`/agents/${encodeURIComponent(a.id)}`} className="text-body font-semibold text-text underline-offset-2 hover:underline">
          {a.name}
        </Link>
        <ModeBadge mode={a.mode} />
      </div>
      <AgentStatus agent={a} />
      <p className="text-label font-normal text-text-2">
        {agentKindWords[a.kind]}
        {a.team ? ` · Team ${a.team}` : ""}
        {a.calls_24h !== undefined ? ` · ${plural(a.calls_24h, "call")} today` : ""}
        {a.blocked_24h ? ` · ${count(a.blocked_24h)} blocked` : ""}
        {a.guarded ? "" : " · Not guarded"}
      </p>
    </li>
  );
}

export function AgentList() {
  const navigate = useNavigate();
  const phone = useMediaQuery("(max-width: 639px)");
  const [status, setStatus] = React.useState<(typeof statusOptions)[number]["value"]>("all");
  const [search, setSearch] = React.useState("");
  const q = useDebounced(search.trim());
  const filters = { status: status === "all" ? undefined : status, q: q || undefined, limit: 100 };
  const agents = useAgents(filters);
  const items = agents.data ? pageItems(agents.data) : undefined;
  const filtered = status !== "all" || !!q;

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Search agents" className="w-full max-w-[320px]">
          <Input type="search" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Name, team or tool" />
        </Field>
        <Field label="Status" className="w-[180px]">
          <Select value={status} onValueChange={(v) => setStatus(v ?? "all")} options={statusOptions.map((o) => ({ value: o.value, label: o.label }))} />
        </Field>
      </div>
      <QueryState
        query={{ ...agents, data: items }}
        loadingLabel="Loading agents"
        errorTitle="Could not load agents"
        loadingVariant="table"
        what="agents"
        isEmpty={(xs) => xs.length === 0}
        empty={
          filtered ? (
            <EmptyState
              icon={<Bot />}
              title="No agents match"
              description="Try another name or status."
              action={
                <Button
                  onClick={() => {
                    setSearch("");
                    setStatus("all");
                  }}
                >
                  Clear the filters
                </Button>
              }
            />
          ) : (
            <EmptyState
              icon={<Bot />}
              title="No agents yet"
              description="Connect an agent by installing the agent hooks: Guard then checks every command, file change and web call your coding agents make, before they run. Agents show up here the first time they call a tool."
              command="kestiro guard hooks install"
            />
          )
        }
      >
        {(xs) => (
          <>
            <p className="text-label font-normal text-text-2" aria-live="polite">
              {plural(pageTotal(agents.data) ?? xs.length, "agent")}
              {filtered ? " match" : ""}
            </p>
            {phone ? (
              <ul className="flex flex-col gap-2" aria-label="Agents">
                {xs.map((a) => (
                  <AgentCard key={a.id} agent={a} />
                ))}
              </ul>
            ) : (
              <DataTable
                aria-label="Agents"
                rows={xs}
                columns={columns}
                getRowId={(a) => a.id}
                onRowOpen={(a) => navigate(`/agents/${encodeURIComponent(a.id)}`)}
                height="auto"
                defaultSort={{ columnId: "name", direction: "asc" }}
              />
            )}
            {agents.hasNextPage ? (
              <Button className="self-start" loading={agents.isFetchingNextPage} onClick={() => void agents.fetchNextPage()}>
                Show more agents
              </Button>
            ) : null}
          </>
        )}
      </QueryState>
    </div>
  );
}
