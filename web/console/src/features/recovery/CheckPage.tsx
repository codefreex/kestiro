import * as React from "react";
import { useNavigate, useParams } from "react-router";
import { Badge, Banner, Button, Card, ConfirmDialog, Dialog, EmptyState, Field, Input, PageHeader, RadioGroup, SeverityBadge, Stat, Textarea } from "@kestiro/ui";
import { ArchiveRestore, CheckCircle2, CircleAlert, Clock3, Copy, Hand, Play, RotateCcw, Settings2, Timer, Trash2 } from "lucide-react";
import { useCreateRecovery } from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { absoluteTime, count } from "../../lib/format";
import { plural } from "../../lib/words";
import { useCrumbs } from "../findings/parts";
import { When } from "../protect/parts";
import { useCheck, useCloseWarning, useRecoveryEvents, useRemoveCheck, useRunCheck, useRuns, useTestRestore, useWriteDownRestore } from "./api";
import { Cases, Repairs } from "./Cases";
import { CheckForm } from "./CheckForm";
import { CheckState, FindingLink, Notes, QuestionIcon, TextLink, bytes, everyWords, failure, kindWords, took, useAct } from "./checkParts";
import type { BackupConfig, BackupResult, CheckRun, CompareResult, HealthResult, JobsResult, RecoveryCheck, RestoreResult, WarningResult, WatchConfig } from "./types";

/** /recovery/checks/:id: one check, what it saw last, and what to do about it. */
export function CheckPage() {
  const { id = "" } = useParams();
  useRecoveryEvents();
  const q = useCheck(id);
  usePageTitle(q.data?.name ?? "Recovery check");
  return (
    <QueryState query={q} loadingLabel="Loading the check" errorTitle="Could not load the check" what="this check">
      {(c) => <Loaded key={c.id} c={c} />}
    </QueryState>
  );
}

function Loaded({ c }: { c: RecoveryCheck }) {
  const w = kindWords[c.kind];
  const crumbs = useCrumbs([{ label: "Recovery", to: "/recovery" }, { label: w.title, to: `/recovery?tab=${w.tab}` }, { label: c.name }]);
  const navigate = useNavigate();
  const run = useRunCheck();
  const remove = useRemoveCheck();
  const act = useAct();
  const [editing, setEditing] = React.useState(false);
  const last = c.last_run;
  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        breadcrumbs={crumbs}
        title={c.name}
        meta={<CheckState check={c} />}
        description={c.kind === "watch" ? `Early warning for ${(c.config as WatchConfig).folder || (c.config as WatchConfig).storage}` : `${c.kind_label}. ${everyWords(c.every_minutes)}.`}
        actions={
          <>
            {c.kind === "watch" ? null : (
              <Button icon={<Play />} loading={run.isPending || c.running} loadingLabel="Checking…" onClick={() => void act("Could not start the check", () => run.mutateAsync(c.id))}>
                Check now
              </Button>
            )}
            <Button variant="ghost" icon={<Settings2 />} onClick={() => setEditing(true)}>
              Settings
            </Button>
            <ConfirmDialog
              trigger={
                <Button variant="ghost" icon={<Trash2 />}>
                  Remove
                </Button>
              }
              title={`Remove ${c.name}?`}
              description={`Kestiro stops ${c.kind === "watch" ? "watching this place" : "checking this"} and closes its findings. What it checked stays as it is.`}
              undoNote="Its history is deleted. You can set it up again."
              confirmLabel={`Remove ${w.one}`}
              confirmingLabel="Removing…"
              onConfirm={async () => {
                if (await act("Could not remove it", () => remove.mutateAsync(c.id))) navigate(`/recovery?tab=${w.tab}`);
              }}
            />
          </>
        }
      />
      {last?.status === "failed" && last.what !== "burst" ? (
        <Banner tone="danger" title="The last check could not be done">
          {failure(last)}
        </Banner>
      ) : null}
      {c.kind === "backup" ? <BackupView c={c} /> : null}
      {c.kind === "watch" ? <WatchView c={c} /> : null}
      {c.kind === "compare" && last && last.status !== "failed" ? <CompareView c={c} r={last.result as CompareResult} /> : null}
      {c.kind === "jobs" && last && last.status !== "failed" ? <JobsView c={c} r={last.result as JobsResult} /> : null}
      {c.kind === "health" && last && last.status !== "failed" ? <HealthView r={last.result as HealthResult} /> : null}
      {!last && c.kind !== "watch" ? <EmptyState icon={<Clock3 />} title="The first check runs now" description="What it finds shows up here." /> : null}
      {c.kind === "compare" || c.kind === "jobs" ? <Repairs check={c} /> : null}
      <History c={c} />
      <CheckForm kind={c.kind} check={c} open={editing} onOpenChange={setEditing} />
    </div>
  );
}

/* ------------------------------------------------------------ backups */

function BackupView({ c }: { c: RecoveryCheck }) {
  const r = c.last_run && c.last_run.status !== "failed" ? (c.last_run.result as BackupResult) : null;
  const cfg = c.config as BackupConfig;
  const test = useTestRestore();
  const act = useAct();
  const [writing, setWriting] = React.useState(false);
  const cloud = cfg.holds === "cloud";
  return (
    <>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Stat label="Proven recovery time" value={c.proven_ms ? took(c.proven_ms) : "Not proven"} icon={<Timer />} hint={c.proven_at ? <>Restored <When iso={c.proven_at} />{cfg.goal_minutes ? `. Your goal is ${plural(cfg.goal_minutes, "minute")}.` : ""}</> : "It was never restored."} />
        <Stat label="Newest backup" value={r?.newest ? <When iso={r.newest.at} /> : "None"} icon={<Clock3 />} hint={r?.newest ? <span className="break-all">{r.newest.name}, {bytes(r.newest.size)}</span> : undefined} />
        <Stat label="Backups kept" value={count(r?.copies ?? 0)} icon={<Copy />} hint={r?.oldest ? <>Oldest <When iso={r.oldest.at} /></> : undefined} />
      </div>
      <div className="flex flex-wrap gap-2">
        {cloud ? null : (
          <Button variant="primary" icon={<ArchiveRestore />} disabled={c.running} loading={test.isPending} loadingLabel="Starting…" onClick={() => void act("Could not start the restore test", () => test.mutateAsync(c.id), { title: "The restore test runs", description: "Kestiro restores the newest backup to a throwaway place. Your data stays as it is." })}>
            Test a restore now
          </Button>
        )}
        <Button icon={<Hand />} onClick={() => setWriting(true)}>
          I restored it myself
        </Button>
      </div>
      {r?.tests?.length ? (
        <section aria-labelledby="questions-title" className="flex flex-col gap-2">
          <h2 id="questions-title" className="text-heading text-text">
            Can you rely on it?
          </h2>
          <Card padding="sm">
            <ul aria-label="Answers about this backup">
              {r.tests.map((t) => (
                <li key={t.id} className="flex gap-3 border-b border-border-1 py-3 last:border-b-0">
                  <QuestionIcon state={t.state} />
                  <div className="min-w-0 flex-1 text-body-sm">
                    <p className="font-medium text-text">{t.title}</p>
                    <p className="break-words text-text-2">{t.detail}</p>
                    {t.fix && t.state !== "good" ? <p className="mt-1 break-words text-text">{t.fix}</p> : null}
                  </div>
                </li>
              ))}
            </ul>
          </Card>
        </section>
      ) : null}
      {c.last_restore ? <RestoreView run={c.last_restore} /> : null}
      <WriteDown c={c} open={writing} onOpenChange={setWriting} />
    </>
  );
}

function RestoreView({ run }: { run: CheckRun }) {
  const r = run.result as RestoreResult;
  const failed = run.status === "failed" && !r.copy;
  const parts: [string, number][] = [
    ["Fetch the backup", r.fetch_ms],
    ["Start a throwaway database", r.start_ms],
    ["Load it", r.load_ms],
    ["Check it", r.check_ms],
  ];
  const shown = parts.filter(([, ms]) => ms > 0);
  return (
    <section aria-labelledby="restore-title" className="flex flex-col gap-3">
      <h2 id="restore-title" className="text-heading text-text">
        Last restore test
      </h2>
      <Card className="flex flex-col gap-4">
        <p className="flex items-start gap-2 text-body-sm text-text">
          {run.status === "ok" ? <CheckCircle2 aria-hidden className="mt-0.5 size-4 shrink-0 text-success" /> : <CircleAlert aria-hidden className="mt-0.5 size-4 shrink-0 text-critical" />}
          <span className="min-w-0 break-words">
            {failed ? failure(run) : run.summary}{" "}
            <span className="text-text-2">
              <When iso={run.started_at} />, by {run.by}
              {r.manual ? ", written down by hand" : ""}
            </span>
          </span>
        </p>
        {shown.length > 1 && !r.manual ? (
          <dl className="grid grid-cols-1 gap-x-6 gap-y-1 text-body-sm sm:grid-cols-2">
            {shown.map(([k, ms]) => (
              <div key={k} className="flex justify-between gap-3">
                <dt className="text-text-2">{k}</dt>
                <dd className="tabular-nums text-text">{took(ms)}</dd>
              </div>
            ))}
          </dl>
        ) : null}
        {r.tables?.length ? (
          <div className="max-h-72 overflow-auto rounded-control border border-border-1" tabIndex={0} role="region" aria-label="Restored tables">
            <table className="w-full text-body-sm">
              <thead className="sticky top-0 bg-card text-left text-label text-text-2">
                <tr>
                  <th scope="col" className="px-3 py-2">Table</th>
                  <th scope="col" className="px-3 py-2 text-right">Rows restored</th>
                  <th scope="col" className="px-3 py-2 text-right">In use now</th>
                </tr>
              </thead>
              <tbody>
                {r.tables.map((t) => (
                  <tr key={t.name} className="border-t border-border-1">
                    <td className="break-all px-3 py-1.5 text-text">{t.name}</td>
                    <td className="px-3 py-1.5 text-right tabular-nums text-text">{count(t.rows)}</td>
                    <td className="px-3 py-1.5 text-right tabular-nums text-text-2">{t.live === null || t.live < 0 ? "Not compared" : count(t.live)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
        <Notes title="Problems" items={r.problems} />
        <Notes title="Notes" items={r.notes} />
      </Card>
    </section>
  );
}

function WriteDown({ c, open, onOpenChange }: { c: RecoveryCheck; open: boolean; onOpenChange: (o: boolean) => void }) {
  const save = useWriteDownRestore();
  const act = useAct();
  const [minutes, setMinutes] = React.useState("");
  const [passed, setPassed] = React.useState("yes");
  const [note, setNote] = React.useState("");
  const [tried, setTried] = React.useState(false);
  const n = Number(minutes);
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Write down a restore"
      description="For a restore you did yourself, for example of a whole server."
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={save.isPending}
            onClick={async () => {
              setTried(true);
              if (!(n > 0)) return;
              if (await act("Could not save it", () => save.mutateAsync({ id: c.id, minutes: n, passed: passed === "yes", note }), { title: "Written down" })) onOpenChange(false);
            }}
          >
            Save
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <Field label="Minutes it took" required error={tried && !(n > 0) ? "Enter how many minutes it took." : undefined}>
          <Input type="number" inputMode="decimal" min={1} value={minutes} onChange={(e) => setMinutes(e.target.value)} />
        </Field>
        <RadioGroup
          label="Did it work?"
          orientation="horizontal"
          value={passed}
          onValueChange={setPassed}
          options={[
            { value: "yes", label: "Yes, everything was there" },
            { value: "no", label: "No" },
          ]}
        />
        <Field label="Note" optional>
          <Textarea rows={2} value={note} onChange={(e) => setNote(e.target.value)} />
        </Field>
      </div>
    </Dialog>
  );
}

/* ------------------------------------------------------------ early warnings */

const stepWords = { done: "Done", asked: "Waits for you", failed: "Did not work" } as const;

function WatchView({ c }: { c: RecoveryCheck }) {
  const cfg = c.config as WatchConfig;
  const b = c.last_run?.what === "burst" ? (c.last_run.result as WarningResult) : null;
  const active = c.last_run?.status === "attention" && b;
  return (
    <>
      {c.problem ? (
        <Banner tone="danger" title="Kestiro cannot look at this place">
          {c.problem}
        </Banner>
      ) : null}
      {active ? <WarningView c={c} b={b} /> : null}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Stat label="Files watched" value={count(c.files)} hint={c.looked_at ? <>Last look <When iso={c.looked_at} /></> : "Kestiro looks for the first time now."} />
        <Stat label="It counts from" value={plural(cfg.min_files, "file")} hint="changed this way at once" />
        <Stat label="When it happens" value={cfg.action === "hold" ? "Warn and stop agents" : "Warn"} hint={cfg.playbook ? `Response plan: ${cfg.playbook}` : "You decide whether to cut the computer off."} />
      </div>
      {b && !active ? (
        <p className="text-body-sm text-text-2">
          Last warning <When iso={b.found_at} />: {b.kind === "encryption" ? "files were encrypted" : "files were deleted"} ({plural(b.files, "file")}). Closed by {b.handled_by || "a person"}.
        </p>
      ) : null}
    </>
  );
}

function WarningView({ c, b }: { c: RecoveryCheck; b: WarningResult }) {
  const close = useCloseWarning();
  const undo = useCreateRecovery();
  const navigate = useNavigate();
  const act = useAct();
  return (
    <section aria-labelledby="warning-title" className="flex flex-col gap-4 rounded-panel border border-critical bg-critical-bg p-4">
      <div className="flex items-start gap-3">
        <CircleAlert aria-hidden className="mt-1 size-5 shrink-0 text-critical" />
        <div className="min-w-0">
          <h2 id="warning-title" className="text-heading text-text">
            {plural(b.files, "file was", "files were")} {b.kind === "encryption" ? "encrypted" : "deleted"} at once
          </h2>
          <p className="max-w-[72ch] text-body-sm text-text">
            {plural(b.files, "file")} of {count(b.of)} in {b.place}, from {absoluteTime(b.first_at)}.
            {b.suffix ? ` Their names now end in ${b.suffix}.` : ""}
            {b.note ? ` There is a note named ${b.note}.` : ""}
          </p>
        </div>
      </div>
      {b.steps?.length ? (
        <ol aria-label="What Kestiro did" className="flex flex-col gap-2">
          {b.steps.map((s, i) => (
            <li key={i} className="flex min-w-0 flex-wrap items-baseline gap-x-2 text-body-sm">
              <Badge tone={s.state === "done" ? "success" : s.state === "asked" ? "medium" : "critical"}>{stepWords[s.state]}</Badge>
              <span className="font-medium text-text">{s.what}</span>
              <span className="min-w-0 break-words text-text-2">{s.detail}</span>
            </li>
          ))}
        </ol>
      ) : null}
      {b.examples?.length ? <p className="break-all text-body-sm text-text-2">For example {b.examples.slice(0, 5).join(", ")}</p> : null}
      <div className="flex flex-wrap items-center gap-2">
        {b.approval_id && !b.answered ? (
          <Button variant="primary" onClick={() => navigate(`/approvals/${encodeURIComponent(b.approval_id!)}`)}>
            Decide about the computer
          </Button>
        ) : null}
        {b.recorded > 0 && b.session ? (
          <Button
            icon={<RotateCcw />}
            loading={undo.isPending}
            loadingLabel="Building the preview…"
            onClick={async () => {
              const r = await act("Could not build the preview", () => undo.mutateAsync({ session_ids: [b.session] }));
              if (r) navigate(`/recovery/${encodeURIComponent((r as { id: string }).id)}`);
            }}
          >
            Preview putting the files back
          </Button>
        ) : null}
        {b.incident_id ? <TextLink to={`/incidents/${encodeURIComponent(b.incident_id)}`}>Open the incident</TextLink> : null}
        <ConfirmDialog
          trigger={<Button variant="ghost">Close this warning</Button>}
          title="Close this warning?"
          description="Do this when you know what happened. Kestiro goes on watching from the state the files are in now."
          confirmLabel="Close the warning"
          tone="primary"
          onConfirm={async () => {
            await act("Could not close it", () => close.mutateAsync(c.id));
          }}
        />
      </div>
    </section>
  );
}

/* ------------------------------------------------------------ comparisons, jobs, data */

function Good({ title, children }: { title: string; children: React.ReactNode }) {
  return <EmptyState icon={<CheckCircle2 />} title={title} description={children} />;
}

function CompareView({ c, r }: { c: RecoveryCheck; r: CompareResult }) {
  const cases = r.cases ?? [];
  return (
    <>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat label="Payments" value={count(r.payments)} />
        <Stat label="Orders in the shop" value={count(r.orders)} />
        <Stat label="Orders in the database" value={count(r.rows)} />
        <Stat label="Do not match" value={count(r.different || cases.length)} hint={`${count(r.matching)} match`} />
      </div>
      {cases.length ? <Cases check={c} cases={cases} /> : <Good title="Everything matches">{`Kestiro compared everything since ${absoluteTime(r.since)}.`}</Good>}
      <Notes title="Good to know" items={r.notes} />
    </>
  );
}

function JobsView({ c, r }: { c: RecoveryCheck; r: JobsResult }) {
  const cases = r.cases ?? [];
  const after = Object.entries(r.stopped_after ?? {}).filter(([, n]) => n > 0);
  return (
    <>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Stat label="Looked at" value={count(r.looked)} />
        <Stat label="Finished" value={count(r.finished)} />
        <Stat label="Stopped halfway" value={count(cases.length)} hint={after.length ? `Most often after: ${after.sort((a, b) => b[1] - a[1])[0]![0]}` : undefined} />
      </div>
      {cases.length ? <Cases check={c} cases={cases} /> : <Good title="Nothing stopped halfway">Every job that Kestiro looked at is finished or still moving.</Good>}
      <Notes title="Good to know" items={r.notes} />
    </>
  );
}

function HealthView({ r }: { r: HealthResult }) {
  const faults = r.faults ?? [];
  return (
    <>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Stat label="Tables" value={count(r.tables)} hint={plural(r.rows, "row")} />
        <Stat label="Rules checked" value={count(r.checks)} />
        <Stat label="Contradictions" value={count(faults.length)} />
      </div>
      {faults.length ? (
        <section aria-labelledby="faults-title" className="flex flex-col gap-3">
          <h2 id="faults-title" className="text-heading text-text">
            What does not add up
          </h2>
          <ul aria-label="What does not add up" className="flex flex-col gap-3">
            {faults.map((f) => (
              <Card as="li" key={`${f.rule} ${f.table} ${f.column} ${f.title}`} className="flex min-w-0 flex-col gap-2">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <SeverityBadge severity={f.severity} />
                  <h3 className="min-w-0 flex-1 basis-60 text-body font-semibold text-text">{f.title}</h3>
                  {f.sure ? null : <Badge tone="lead">A guess from names or most rows</Badge>}
                </div>
                <p className="break-all font-mono text-[12px] text-text-2">
                  {f.table}
                  {f.column ? `.${f.column}` : ""} · {plural(f.rows, "row")} of {count(f.of)}
                </p>
                <p className="max-w-[72ch] break-words text-body-sm text-text">{f.detail}</p>
                {f.examples?.length ? <p className="break-words text-body-sm text-text-2">For example {f.examples.join(", ")}</p> : null}
                <p className="max-w-[72ch] break-words text-body-sm text-text">
                  <span className="text-text-2">What to do: </span>
                  {f.fix}
                </p>
                <p className="text-body-sm">
                  <FindingLink uid={f.finding_uid} id={f.finding_id} />
                </p>
              </Card>
            ))}
          </ul>
        </section>
      ) : (
        <Good title="The data agrees with itself">{`Kestiro checked ${plural(r.checks, "rule")} in ${plural(r.tables, "table")}.`}</Good>
      )}
      <Notes title="Not checked" items={r.skipped} />
    </>
  );
}

/* ------------------------------------------------------------ history */

const whatWords = { check: "Check", restore: "Restore test", burst: "Warning" } as const;

function History({ c }: { c: RecoveryCheck }) {
  const q = useRuns(c.id);
  const items = q.data?.items ?? [];
  if (items.length < 2) return null;
  return (
    <details className="rounded-panel border border-border-1 bg-card">
      <summary className="cursor-pointer px-4 py-3 text-body-sm font-medium text-text hover:bg-hover focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-focus">History ({items.length})</summary>
      <ul aria-label="History" className="border-t border-border-1 px-4">
        {items.map((r) => (
          <li key={r.id} className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 border-b border-border-1 py-2 text-body-sm last:border-b-0">
            <span className="w-28 shrink-0 text-text-2">
              <When iso={r.started_at} />
            </span>
            <span className="min-w-0 flex-1 basis-60 break-words text-text">
              {whatWords[r.what]}: {r.status === "failed" ? failure(r) : r.summary}
            </span>
            <span className="text-text-2">{r.by}</span>
          </li>
        ))}
      </ul>
    </details>
  );
}
