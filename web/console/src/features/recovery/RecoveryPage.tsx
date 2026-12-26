import { Link, Route, Routes, useNavigate, useSearchParams } from "react-router";
import { Badge, Button, Card, CodeBlock, EmptyState, PageHeader, StatusPill, Tabs, useToast } from "@kestiro/ui";
import { Database, History, RefreshCw, RotateCcw } from "lucide-react";
import {
  describeError,
  pageItems,
  useCaptureSources,
  useCheckCaptureSource,
  useCreateRecovery,
  useRecoveries,
  useRecoverySessions,
  type CaptureSource,
  type Recovery,
  type RecoverySession,
} from "../../api";
import { routeById } from "../../app/routeMeta";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { absoluteTime, count } from "../../lib/format";
import { plural } from "../../lib/words";
import { When } from "../protect/parts";
import { recoveryStatusWords } from "../protect/words";
import { CheckPage } from "./CheckPage";
import { ChecksTab } from "./ChecksTab";
import { RecoveryDetail, recoveryStatusPill, totalsLine } from "./RecoveryDetail";
import { SitePage, SitesTab } from "./Sites";
import { useRecoveryEvents } from "./api";
import { kindWords } from "./checkParts";
import type { CheckKind } from "./types";

/**
 * /recovery/*: undo what an agent changed in databases, shops, websites, folders and file storage.
 * Pick a session (grouped by agent), read the preview (rows to restore, human edits kept,
 * conflicts, money), approve and apply, check the result, and undo the recovery itself if needed.
 * The other tabs keep the way back open: backups that restore, early warnings of mass encryption,
 * payments that match orders, unfinished jobs, data that agrees with itself, websites and shops.
 */
export default function RecoveryPage() {
  return (
    <Routes>
      <Route index element={<RecoveryHome />} />
      <Route path="checks/:id" element={<CheckPage />} />
      <Route path="sites/:id" element={<SitePage />} />
      <Route path=":id" element={<RecoveryDetail />} />
    </Routes>
  );
}

const kinds: CheckKind[] = ["backup", "watch", "compare", "jobs", "health"];

function RecoveryHome() {
  const meta = routeById("recovery");
  usePageTitle(meta.title);
  useRecoveryEvents();
  const [params, setParams] = useSearchParams();
  const items = [
    { value: "undo", label: "Undo changes", content: <UndoTab /> },
    ...kinds.map((k) => ({ value: kindWords[k].tab, label: kindWords[k].title, content: <ChecksTab kind={k} /> })),
    { value: "sites", label: "Websites and shops", content: <SitesTab /> },
  ];
  const asked = params.get("tab");
  const tab = items.some((i) => i.value === asked) ? asked! : "undo";
  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={meta.title} description={meta.description} />
      <Tabs aria-label="Recovery" value={tab} onValueChange={(v) => setParams(v === "undo" ? {} : { tab: v }, { replace: true })} panelClassName="pt-5" items={items} />
    </div>
  );
}

function UndoTab() {
  return (
    <div className="flex flex-col gap-6">
      <RecoveryList />
      <SessionsByAgent />
      <Sources />
    </div>
  );
}

/* ------------------------------------------------------------ recoveries */

function RecoveryRow({ r }: { r: Recovery }) {
  const pill = recoveryStatusPill(r.status);
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-border-1 py-2.5 last:border-b-0">
      <Link to={`/recovery/${encodeURIComponent(r.id)}`} className="text-body-sm font-medium text-text underline-offset-2 hover:underline">
        Recovery of {plural(r.session_ids.length, "session")} · {absoluteTime(r.created_at)}
      </Link>
      <StatusPill status={pill}>{recoveryStatusWords[r.status]}</StatusPill>
      {r.totals ? <span className="text-label font-normal text-text-2">{totalsLine(r.totals)}</span> : null}
    </li>
  );
}

function RecoveryList() {
  const q = useRecoveries({ limit: 20 });
  const items = q.data ? pageItems(q.data) : undefined;
  return (
    <section aria-labelledby="recoveries-title" className="flex flex-col gap-2">
      <h2 id="recoveries-title" className="text-heading text-text">
        Recoveries
      </h2>
      <QueryState
        query={{ ...q, data: items }}
        loadingLabel="Loading recoveries"
        errorTitle="Could not load recoveries"
        what="recoveries"
        isEmpty={(xs) => xs.length === 0}
        empty={
          <EmptyState
            icon={<History />}
            title="No recoveries yet"
            description="When an agent changes data you did not want changed, pick its session below. Kestiro shows exactly what it would put back, keeps what people changed since, and waits for your approval."
            command={routeById("recovery").command}
          />
        }
      >
        {(xs) => (
          <Card padding="sm">
            <ul aria-label="Recoveries">
              {xs.map((r) => (
                <RecoveryRow key={r.id} r={r} />
              ))}
            </ul>
            {q.hasNextPage ? (
              <Button variant="ghost" className="mt-2" loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
                Show older recoveries
              </Button>
            ) : null}
          </Card>
        )}
      </QueryState>
    </section>
  );
}

/* ------------------------------------------------------------ sessions by agent */

function groupByAgent(sessions: RecoverySession[]): { agent: string; sessions: RecoverySession[] }[] {
  const map = new Map<string, RecoverySession[]>();
  for (const s of sessions) {
    const k = s.agent_name;
    map.set(k, [...(map.get(k) ?? []), s]);
  }
  return [...map.entries()].map(([agent, ss]) => ({ agent, sessions: ss }));
}

function PreviewButton({ sessions, label, variant = "secondary" }: { sessions: RecoverySession[]; label: string; variant?: "primary" | "secondary" }) {
  const create = useCreateRecovery();
  const navigate = useNavigate();
  const toast = useToast();
  return (
    <Button
      size="sm"
      variant={variant}
      icon={<RotateCcw aria-hidden />}
      loading={create.isPending}
      loadingLabel="Building the preview…"
      onClick={async () => {
        try {
          const r = await create.mutateAsync({ session_ids: sessions.map((s) => s.session_id) });
          navigate(`/recovery/${encodeURIComponent(r.id)}`);
        } catch (e) {
          const d = describeError(e);
          toast.show({ tone: "error", title: "Could not build the preview", description: d.detail ?? d.title });
        }
      }}
    >
      {label}
    </Button>
  );
}

function SessionsByAgent() {
  const q = useRecoverySessions({ limit: 100 });
  const items = q.data ? pageItems(q.data) : undefined;
  return (
    <section aria-labelledby="sessions-title" className="flex flex-col gap-2">
      <div>
        <h2 id="sessions-title" className="text-heading text-text">
          Agent sessions that changed data
        </h2>
        <p className="text-body-sm text-text-2">Grouped by agent, newest first. Previewing changes nothing.</p>
      </div>
      <QueryState
        query={{ ...q, data: items }}
        loadingLabel="Loading agent sessions"
        errorTitle="Could not load agent sessions"
        what="agent sessions"
        isEmpty={(xs) => xs.length === 0}
        empty={<EmptyState icon={<Database />} title="No agent changes recorded" description="Once a source below records change history, every change an agent makes is kept for the undo window and listed here by session." />}
      >
        {(xs) => (
          <div className="flex flex-col gap-3">
            {groupByAgent(xs).map((g) => {
              const open = g.sessions.filter((s) => (!s.recovery_id && !s.recovered) || !!s.new_changes);
              return (
                <Card as="section" key={g.agent} aria-label={`Sessions of ${g.agent}`} className="flex flex-col gap-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-subheading text-text">{g.agent}</h3>
                    {open.length > 1 ? <PreviewButton sessions={open} label={`Preview undo of all ${open.length} sessions`} /> : null}
                  </div>
                  <ul>
                    {g.sessions.map((s) => (
                      <li key={s.session_id} className="flex flex-wrap items-center gap-x-3 gap-y-1.5 border-b border-border-1 py-2 last:border-b-0">
                        <div className="min-w-0 flex-1">
                          <p className="text-body-sm text-text">
                            <Link to={`/agents/sessions/${encodeURIComponent(s.session_id)}`} className="font-medium text-text underline-offset-2 hover:underline">
                              <When iso={s.started_at} />
                            </Link>{" "}
                            · {plural(s.changes, "change")}
                          </p>
                          <p className="text-label font-normal text-text-2">
                            {s.sources.join(", ")}
                            {s.tables && s.tables.length > 0 ? ` · ${s.tables.join(", ")}` : ""}
                            {" · "}
                            <span className="font-mono break-all">{s.session_id}</span>
                          </p>
                        </div>
                        {s.recovery_id ? (
                          <Link to={`/recovery/${encodeURIComponent(s.recovery_id)}`} className="text-label font-semibold text-link underline-offset-2 hover:underline">
                            Open its recovery
                          </Link>
                        ) : s.recovered ? (
                          <span className="text-label font-normal text-text-2">Already recovered</span>
                        ) : (
                          <PreviewButton sessions={[s]} label="Preview undo" />
                        )}
                        {s.new_changes ? (
                          <>
                            <span className="text-label font-normal text-text-2">{plural(s.new_changes, "change")} since, not recovered yet</span>
                            <PreviewButton sessions={[s]} label="Preview undo of the rest" />
                          </>
                        ) : null}
                      </li>
                    ))}
                  </ul>
                </Card>
              );
            })}
            {q.hasNextPage ? (
              <Button className="self-start" loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
                Show older sessions
              </Button>
            ) : null}
          </div>
        )}
      </QueryState>
    </section>
  );
}

/* ------------------------------------------------------------ sources */

const sourceKindWords: Record<CaptureSource["kind"], string> = {
  postgres: "PostgreSQL",
  mysql: "MySQL",
  mariadb: "MariaDB",
  sqlite: "SQLite",
  woocommerce: "WooCommerce",
  shopify: "Shopify",
  wordpress: "WordPress",
  stripe: "Stripe",
  files: "Folder",
  storage: "File storage",
};

const sourceStatus: Record<CaptureSource["status"], { pill: "live" | "idle" | "failed" | "waiting"; label: string }> = {
  capturing: { pill: "live", label: "Recording changes" },
  paused: { pill: "idle", label: "Paused" },
  not_ready: { pill: "waiting", label: "Not ready" },
  error: { pill: "failed", label: "Error" },
};

function SourceCard({ source: s }: { source: CaptureSource }) {
  const check = useCheckCaptureSource();
  const toast = useToast();
  const failing = s.checks.filter((c) => !c.ok);
  const st = sourceStatus[s.status];
  return (
    <Card as="li" className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-subheading text-text">{s.name}</h3>
        <Badge tone="outline">{sourceKindWords[s.kind]}</Badge>
        <StatusPill status={st.pill}>{st.label}</StatusPill>
        <Button
          size="sm"
          variant="ghost"
          className="ml-auto"
          icon={<RefreshCw aria-hidden />}
          loading={check.isPending}
          loadingLabel="Checking…"
          onClick={async () => {
            try {
              const r = await check.mutateAsync(s.id);
              toast.show({ tone: r.checks.every((c) => c.ok) ? "success" : "error", title: r.checks.every((c) => c.ok) ? `${s.name} is ready` : `${s.name} still needs attention` });
            } catch (e) {
              const d = describeError(e);
              toast.show({ tone: "error", title: "Could not check the source", description: d.detail ?? d.title });
            }
          }}
        >
          Check again
        </Button>
      </div>
      <p className="text-label font-normal text-text-2">
        Undo window {plural(s.retention_days, "day")}
        {s.oldest_change_at ? ` · oldest change ${absoluteTime(s.oldest_change_at)}` : ""}
        {s.last_change_at ? ` · last change ${absoluteTime(s.last_change_at)}` : ""}
        {s.changes_24h !== undefined ? ` · ${count(s.changes_24h)} changes in 24 h` : ""}
      </p>
      {s.method ? (
        <p className="text-label font-normal text-text-2">
          <span className="font-medium text-text">Recorded by:</span> {s.method}.{s.method_note ? ` ${s.method_note}` : ""}
        </p>
      ) : null}
      {s.cleaned_at || s.next_cleanup_at ? (
        <p className="text-label font-normal text-text-2">
          Old history{s.cleaned_at ? ` last removed ${absoluteTime(s.cleaned_at)}` : ""}
          {s.cleaned_at && s.next_cleanup_at ? "," : ""}
          {s.next_cleanup_at ? ` next ${absoluteTime(s.next_cleanup_at)}` : ""}
        </p>
      ) : null}
      {failing.length > 0 ? (
        <ul className="flex flex-col gap-2" aria-label={`Checks that failed for ${s.name}`}>
          {failing.map((c, i) => (
            <li key={i} className="flex flex-col gap-1">
              <p className="text-body-sm text-text">
                <span className="font-semibold">{c.name}:</span> {c.message ?? "Not ready."}
              </p>
              {c.fix_command ? <CodeBlock code={c.fix_command} language="shell" compact label={`Fix for ${c.name}`} /> : null}
            </li>
          ))}
        </ul>
      ) : null}
    </Card>
  );
}

function Sources() {
  const q = useCaptureSources();
  return (
    <section aria-labelledby="sources-title" className="flex flex-col gap-2">
      <div>
        <h2 id="sources-title" className="text-heading text-text">
          Change history sources
        </h2>
        <p className="text-body-sm text-text-2">Databases and stores where Kestiro records every change, so agent changes can be undone.</p>
      </div>
      <QueryState
        query={{ ...q, data: q.data?.items }}
        loadingLabel="Loading sources"
        errorTitle="Could not load the sources"
        what="change history sources"
        isEmpty={(xs) => xs.length === 0}
        empty={<EmptyState icon={<Database />} title="No source records change history yet" description="Connect a database or store so Kestiro can keep what agents change and put it back." command={routeById("recovery").command} />}
      >
        {(xs) => (
          <ul className="grid grid-cols-1 gap-3 lg:grid-cols-2" aria-label="Change history sources">
            {xs.map((s) => (
              <SourceCard key={s.id} source={s} />
            ))}
          </ul>
        )}
      </QueryState>
    </section>
  );
}
