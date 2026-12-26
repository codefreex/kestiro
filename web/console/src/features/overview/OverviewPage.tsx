import * as React from "react";
import { Link } from "react-router";
import { Badge, Card, CardHeader, CodeBlock, EmptyState, GlyphListening, PageHeader, SeverityShape, Stat, cn } from "@kestiro/ui";
import {
  Activity,
  Bot,
  CheckCircle2,
  Circle,
  ClipboardCheck,
  Cpu,
  FlaskConical,
  Gauge,
  ShieldAlert,
  ShieldCheck,
  Siren,
  Wrench,
  History,
  Globe,
  Search,
  type LucideIcon,
} from "lucide-react";
import { pageItems, useEventStreamConnected, useEvents, useStatus, type EventSourceKind, type RuntimeEvent, type Status, type SubjectRef } from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { environmentLabels, environmentOrder, levelLabel } from "../../lib/automation";
import { absoluteTime, count, relativeTime } from "../../lib/format";
import { isolationWords, plural, severityWords } from "../../lib/words";
import { routeById } from "../../app/routeMeta";

/* ------------------------------------------------------------ status bar */

function Tile({ to, label, value, hint, icon }: { to: string; label: string; value: React.ReactNode; hint?: React.ReactNode; icon: React.ReactNode }) {
  return (
    <li className="min-w-0">
      <Link
        to={to}
        className="block h-full rounded-panel no-underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus [&>div]:h-full [&>div]:hover:border-border-3"
      >
        <Stat label={label} value={value} hint={hint} icon={icon} />
      </Link>
    </li>
  );
}

export function StatusBar({ status }: { status: Status }) {
  const prod = status.automation.find((a) => a.environment === "production");
  const others = environmentOrder
    .filter((e) => e !== "production")
    .map((e) => status.automation.find((a) => a.environment === e))
    .filter((a): a is NonNullable<typeof a> => !!a)
    .map((a) => `${environmentLabels[a.environment]}: ${levelLabel(a.level)}`)
    .join(" · ");
  const f = status.findings;
  return (
    <section aria-labelledby="status-bar-title">
      <h2 id="status-bar-title" className="sr-only">
        Status bar
      </h2>
      <ul className="grid grid-cols-1 gap-3 min-[480px]:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-6">
        <Tile
          to="/settings?section=models"
          label="Model"
          icon={<Cpu aria-hidden />}
          value={status.model.connected ? <span className="text-body break-all">{status.model.default ? status.model.default.slice(status.model.default.indexOf(":") + 1) : (status.model.provider ?? "Connected")}</span> : "Not connected"}
          hint={status.model.connected ? "Your own model key, used for reviews and fixes." : (status.model.reason ?? "Connect a model to review and fix code.")}
        />
        <Tile
          to="/settings"
          label="Proof runs"
          icon={<FlaskConical aria-hidden />}
          value={status.sandbox.available ? "Ready" : "Not available"}
          hint={status.sandbox.available ? (status.sandbox.kind ? isolationWords[status.sandbox.kind] : "Findings are reproduced away from your system.") : (status.sandbox.reason ?? "Findings cannot be confirmed without it.")}
        />
        <Tile
          to="/settings?section=automation"
          label="Automation level"
          icon={<Gauge aria-hidden />}
          value={prod ? levelLabel(prod.level) : "Not set"}
          hint={prod ? (others ? `In production. ${others}` : "In production.") : "Choose how much Kestiro may do on its own."}
        />
        <Tile
          to="/agents"
          label="Agents guarded"
          icon={<Bot aria-hidden />}
          value={`${count(status.guard.agents_guarded)} of ${count(status.guard.agents_total)}`}
          hint={status.guard.agents_total === 0 ? "No agents seen yet." : status.guard.agents_guarded < status.guard.agents_total ? "Some agents run without Guard." : "Every agent seen goes through Guard."}
        />
        <Tile
          to="/findings"
          label="Open confirmed findings"
          icon={<ShieldAlert aria-hidden />}
          value={
            <span className="inline-flex items-center gap-2">
              {count(f.open_confirmed)}
              {f.open_critical_confirmed > 0 ? (
                <Badge tone="critical" icon={<SeverityShape severity="critical" />}>
                  {count(f.open_critical_confirmed)} critical
                </Badge>
              ) : null}
            </span>
          }
          hint={`Proof attached. ${plural(f.open_total, "open finding")} in all.`}
        />
        <Tile
          to="/approvals"
          label="Pending approvals"
          icon={<ClipboardCheck aria-hidden />}
          value={count(status.approvals.pending)}
          hint={
            status.approvals.pending > 0 && status.approvals.next_expires_at
              ? new Date(status.approvals.next_expires_at).getTime() <= Date.now()
                ? "The next one ran out of time and is being denied."
                : `If nobody decides, the next one is denied ${relativeTime(status.approvals.next_expires_at)}.`
              : "Nothing is waiting for you."
          }
        />
      </ul>
    </section>
  );
}

/* ------------------------------------------------------------ next steps */

interface Step {
  id: string;
  done: boolean;
  title: string;
  description: string;
  command: string;
}

export function nextSteps(status: Status): Step[] {
  return [
    {
      id: "model",
      done: status.setup.model_connected,
      title: "Connect a model",
      description: "Kestiro uses your own model key to review code and write fixes. The key stays on this computer.",
      command: "kestiro models connect anthropic",
    },
    {
      id: "hooks",
      // Agents already going through Guard means Guard checks them, however the hooks were set up.
      done: status.setup.agent_hooks_installed || status.guard.agents_guarded > 0,
      title: "Install agent hooks",
      description: "Guard then checks every command, file change and web call your coding agents make, before they run.",
      command: "kestiro guard hooks install",
    },
    {
      id: "scan",
      done: status.setup.first_scan_done,
      title: "Run a scan",
      description: "Finds security problems in this project. Kestiro tries to reproduce each one before calling it confirmed.",
      command: "kestiro scan .",
    },
  ];
}

/**
 * How much of Get started is done, as a ring that fills when the real setup status changes
 * (stroke-dashoffset transition; instant under Reduce Motion). The text beside it carries the meaning.
 */
export function ProgressRing({ done, total, size = 28 }: { done: number; total: number; size?: number }) {
  const r = 11;
  const len = 2 * Math.PI * r;
  const frac = total > 0 ? Math.max(0, Math.min(1, done / total)) : 0;
  return (
    <svg aria-hidden viewBox="0 0 28 28" width={size} height={size} data-progress={`${done}/${total}`} className="shrink-0">
      <circle cx="14" cy="14" r={r} fill="none" stroke="var(--k-border-2)" strokeWidth="2.5" />
      <circle
        cx="14"
        cy="14"
        r={r}
        fill="none"
        stroke="var(--k-brand-on-surface)"
        strokeWidth="2.5"
        strokeLinecap="round"
        strokeDasharray={len}
        strokeDashoffset={len * (1 - frac)}
        transform="rotate(-90 14 14)"
        style={{ transition: "stroke-dashoffset 400ms cubic-bezier(0.2,0,0,1)" }}
      />
    </svg>
  );
}

export function NextSteps({ status }: { status: Status }) {
  const steps = nextSteps(status);
  const doneCount = steps.filter((s) => s.done).length;
  if (doneCount === steps.length) return null;
  return (
    <section aria-labelledby="next-steps-title" className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="next-steps-title" className="text-heading text-text">
          Get started
        </h2>
        <span className="flex items-center gap-2 text-label text-text-2">
          <ProgressRing done={doneCount} total={steps.length} />
          {doneCount} of {steps.length} done
        </span>
      </div>
      <ol className="grid grid-cols-1 gap-3 lg:grid-cols-3">
        {steps.map((step, i) => (
          <li key={step.id} className="min-w-0">
            <Card className={cn("flex h-full flex-col gap-3", step.done && "opacity-90")}>
              <div className="flex items-start gap-2">
                {step.done ? (
                  <CheckCircle2 aria-hidden className="mt-0.5 size-4 shrink-0 text-success" />
                ) : (
                  <Circle aria-hidden className="mt-0.5 size-4 shrink-0 text-text-2" />
                )}
                <div className="min-w-0">
                  <h3 className="text-subheading text-text">
                    {i + 1}. {step.title}
                  </h3>
                  <p className="text-label font-normal text-text-2">{step.done ? "Done" : "To do"}</p>
                </div>
              </div>
              <p className="text-body-sm text-text-2">{step.description}</p>
              {step.done ? null : (
                <div className="mt-auto">
                  <CodeBlock code={step.command} language="shell" compact label="Run in a terminal" />
                </div>
              )}
            </Card>
          </li>
        ))}
      </ol>
    </section>
  );
}

/* ------------------------------------------------------------ recent activity */

const sourceIcons: Partial<Record<EventSourceKind, LucideIcon>> = {
  guard: ShieldCheck,
  scan: Search,
  fix: Wrench,
  approval: ClipboardCheck,
  recovery: History,
  asset: Globe,
  sensor: Siren,
};

const subjectPaths: Partial<Record<SubjectRef["type"], (id: string) => string>> = {
  finding: (id) => `/findings/${encodeURIComponent(id)}`,
  fix: (id) => `/fixes/${encodeURIComponent(id)}`,
  scan: (id) => `/scans/${encodeURIComponent(id)}`,
  agent: (id) => `/agents/${encodeURIComponent(id)}`,
  guard_session: (id) => `/agents/sessions/${encodeURIComponent(id)}`,
  approval: (id) => `/approvals/${encodeURIComponent(id)}`,
  recovery: (id) => `/recovery/${encodeURIComponent(id)}`,
  asset: (id) => `/assets/${encodeURIComponent(id)}`,
  report: (id) => `/reports/${encodeURIComponent(id)}`,
  incident: (id) => `/incidents/${encodeURIComponent(id)}`,
};

/** A row of Recent activity: a recorded event, with a short note from its payload where it helps. */
export type ActivityItem = RuntimeEvent & { note?: string };

const num = (v: unknown): number | undefined => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : undefined);

/** What the event's payload adds to its title: findings a scan reported, actions Guard would have blocked. */
function activityNote(e: RuntimeEvent): string | undefined {
  const p = e.payload ?? {};
  if (e.kind === "scan.finished") {
    const found = num(p.findings);
    const fresh = num(p.new_findings);
    if (found === undefined) return undefined;
    return fresh === undefined ? plural(found, "finding") : `${plural(found, "finding")}, ${count(fresh)} new`;
  }
  if (e.kind === "guard.checked") {
    const wouldBlock = num(p.would_block);
    return wouldBlock ? `${plural(wouldBlock, "action")} would have been blocked in enforce mode` : undefined;
  }
  return undefined;
}

/**
 * Recent activity is the server's event list as it is: scans (`scan.finished`) and what Guard let
 * through (`guard.checked`) are recorded events, so nothing is rebuilt here. Exported for tests.
 */
export function activityItems(events: RuntimeEvent[], limit = 8): ActivityItem[] {
  return [...events]
    .sort((a, b) => new Date(b.ts).getTime() - new Date(a.ts).getTime())
    .slice(0, limit)
    .map((e) => ({ ...e, note: activityNote(e) }));
}

function ActivityRow({ event }: { event: ActivityItem }) {
  const Icon = sourceIcons[event.source] ?? Activity;
  const to = event.subject ? subjectPaths[event.subject.type]?.(event.subject.id) : undefined;
  return (
    <li className="flex items-start gap-3 border-b border-border-1 py-2.5 last:border-b-0">
      <span aria-hidden className="mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-menu bg-hover text-text-2 [&_svg]:size-4">
        <Icon />
      </span>
      <div className="min-w-0 flex-1">
        <p className="text-body-sm text-text">
          {to ? (
            <Link to={to} className="text-text underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus">
              {event.title}
            </Link>
          ) : (
            event.title
          )}
          {event.note ? <span className="text-text-2">{`: ${event.note}`}</span> : null}
        </p>
        <p className="text-label font-normal text-text-2">
          {event.actor_name ? `${event.actor_name} · ` : ""}
          <time dateTime={event.ts} title={absoluteTime(event.ts)}>
            {relativeTime(event.ts)}
          </time>
        </p>
      </div>
      {event.severity && event.severity !== "info" ? (
        <Badge tone={event.severity} icon={<SeverityShape severity={event.severity} />} className="shrink-0">
          {severityWords[event.severity]}
        </Badge>
      ) : null}
    </li>
  );
}

export function RecentActivity() {
  const events = useEvents({ limit: 8 });
  const streamConnected = useEventStreamConnected();
  return (
    <Card as="section" aria-labelledby="activity-title" className="flex flex-col gap-1">
      <CardHeader
        title={<span id="activity-title">Recent activity</span>}
        level={2}
        actions={
          <Link to={`/${routeById("runtime").path}`} className="text-label font-semibold text-link underline-offset-2 hover:underline">
            See all activity
          </Link>
        }
      />
      <QueryState
        query={{ ...events, data: events.data ? activityItems(pageItems(events.data)) : undefined }}
        loadingLabel="Loading recent activity"
        errorTitle="Could not load recent activity"
        isEmpty={(items) => items.length === 0}
        what="activity"
        empty={
          <EmptyState
            level={3}
            glyph={<GlyphListening connected={streamConnected} />}
            title="No activity yet"
            description={
              streamConnected
                ? "Listening. Scans, agent calls Guard checked, approvals and stops show up here as they happen."
                : "Scans, agent calls Guard checked, approvals and stops show up here as they happen, once the live connection is back."
            }
            command="kestiro scan ."
          />
        }
      >
        {(items) => (
          <ul aria-label="Recent activity" aria-live="polite" aria-relevant="additions">
            {items.map((e) => (
              <ActivityRow key={e.id} event={e} />
            ))}
          </ul>
        )}
      </QueryState>
    </Card>
  );
}

/* ------------------------------------------------------------ page */

export default function OverviewPage() {
  usePageTitle("Overview");
  const status = useStatus();
  const meta = routeById("overview");
  return (
    <div className="flex flex-col gap-6">
      <PageHeader title={meta.title} description={meta.description} meta={status.data?.project ? <Badge tone="outline">{status.data.project.name}</Badge> : null} />
      <QueryState query={status} loadingLabel="Loading status" errorTitle="Could not load the status" loadingVariant="skeleton">
        {(s) => (
          <div className="flex flex-col gap-6">
            <StatusBar status={s} />
            <NextSteps status={s} />
          </div>
        )}
      </QueryState>
      <RecentActivity />
    </div>
  );
}
