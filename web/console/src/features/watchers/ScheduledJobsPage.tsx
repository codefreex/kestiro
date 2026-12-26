import * as React from "react";
import { Link, Route, Routes, useNavigate, useParams, useSearchParams } from "react-router";
import { Badge, Banner, Button, Card, CardHeader, ConfirmDialog, EmptyState, PageHeader, Sheet, UsageMeter, useToast } from "@kestiro/ui";
import { CalendarClock, CheckCircle2, Pause, Pencil, Play, Plus, ShieldCheck, Square, Trash2 } from "lucide-react";
import { describeError } from "../../api/client";
import { useAssets } from "../../api/hooks/assets";
import { pageItems } from "../../api/hooks/paged";
import { routeById } from "../../app/routeMeta";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { environmentLabels, levelLabel } from "../../lib/automation";
import { absoluteTime, relativeTime, usd } from "../../lib/format";
import { BackLink } from "../protect/parts";
import { JobForm } from "./JobForm";
import { jobEndpoints, useJob, useJobAction, useJobNotes, useJobPolicies, useJobRuns, useJobs, usePresets, type Job, type JobInput, type Preset } from "./api";
import { JobStatePill, causeWords, runStatusWords, scheduleWords, triggerWords, whenWords } from "./words";

/**
 * /scheduled-jobs/*: custom agents that run on a schedule, on each pull request or on an event.
 * Every job starts paused and runs only after a person reviews it as it is.
 */
export default function ScheduledJobsPage() {
  return (
    <Routes>
      <Route index element={<JobList />} />
      <Route path="new" element={<NewJob />} />
      <Route path=":id" element={<JobDetail />} />
    </Routes>
  );
}

function JobList() {
  const meta = routeById("scheduled-jobs");
  usePageTitle(meta.title);
  const navigate = useNavigate();
  const q = useJobs();
  const items = q.data ? pageItems(q.data) : undefined;
  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={meta.title}
        description={meta.description}
        actions={
          items && items.length > 0 ? (
            <Button variant="primary" icon={<Plus aria-hidden />} onClick={() => navigate("/scheduled-jobs/new")}>
              New scheduled job
            </Button>
          ) : null
        }
      />
      <QueryState
        query={{ ...q, data: items }}
        loadingLabel="Loading scheduled jobs"
        errorTitle="Could not load scheduled jobs"
        what="scheduled jobs"
        isEmpty={(xs) => xs.length === 0}
        empty={<EmptyJobs />}
      >
        {(xs) => (
          <ul className="flex flex-col divide-y divide-border-1 rounded-panel border border-border-1 bg-card" aria-label="Scheduled jobs">
            {xs.map((j) => (
              <JobRow key={j.id} j={j} />
            ))}
          </ul>
        )}
      </QueryState>
    </div>
  );
}

function EmptyJobs() {
  const navigate = useNavigate();
  const presets = usePresets();
  return (
    <div className="flex flex-col gap-4">
      <EmptyState
        icon={<CalendarClock />}
        title="No scheduled jobs yet"
        description="A scheduled job runs Kestiro on a schedule, on each new pull request, or when something happens, such as a new advisory, within a budget you set. It starts paused and runs only after you review it."
        action={
          <Button variant="primary" icon={<Plus aria-hidden />} onClick={() => navigate("/scheduled-jobs/new")}>
            New scheduled job
          </Button>
        }
        command="kestiro scheduled-jobs create --preset dependency-watcher"
      />
      {presets.data ? <PresetGrid presets={presets.data.items} onPick={(p) => navigate(`/scheduled-jobs/new?preset=${encodeURIComponent(p.id)}`)} /> : null}
    </div>
  );
}

function PresetGrid({ presets, onPick }: { presets: Preset[]; onPick: (p: Preset) => void }) {
  return (
    <section aria-labelledby="presets-title" className="flex flex-col gap-3">
      <h2 id="presets-title" className="text-subheading text-text">
        Start from a ready-made job
      </h2>
      <ul className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3" aria-label="Ready-made jobs">
        {presets.map((p) => (
          <Card as="li" interactive key={p.id} className="relative flex flex-col gap-2">
            <h3 className="text-body font-semibold text-text">
              <button
                type="button"
                onClick={() => onPick(p)}
                className="text-left after:absolute after:inset-0 hover:underline focus-visible:outline-none"
              >
                {p.name}
              </button>
            </h3>
            <p className="text-body-sm text-text-2">{p.description}</p>
            <p className="text-label text-text-3">
              {whenWords({ schedule: p.defaults.schedule, triggers: p.defaults.triggers ?? [] })}
            </p>
          </Card>
        ))}
      </ul>
    </section>
  );
}

function JobRow({ j }: { j: Job }) {
  return (
    <li className="flex flex-col gap-2 px-4 py-3 transition-colors hover:bg-hover sm:flex-row sm:items-center sm:gap-4">
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2">
          <Link
            to={`/scheduled-jobs/${encodeURIComponent(j.id)}`}
            className="truncate rounded-control text-body font-semibold text-text no-underline hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus"
          >
            {j.name}
          </Link>
          {!j.reviewed ? <Badge tone="medium">Needs your review</Badge> : null}
        </div>
        <p className="truncate text-body-sm text-text-2">{whenWords(j)}</p>
      </div>
      <div className="flex shrink-0 flex-wrap items-center gap-3 text-label text-text-2">
        <span>
          Today {usd(j.spent_today_usd)} of {usd(j.budget.per_day_usd)}
        </span>
        {j.next_run_at ? <span>Next {relativeTime(j.next_run_at)}</span> : null}
        <JobStatePill job={j} />
      </div>
    </li>
  );
}

function NewJob() {
  usePageTitle("New scheduled job");
  const navigate = useNavigate();
  const toast = useToast();
  const [params, setParams] = useSearchParams();
  const presets = usePresets();
  const create = useJobAction(jobEndpoints.create);
  const presetID = params.get("preset");
  const preset = presets.data?.items.find((p) => p.id === presetID);
  const scratch = presetID === "scratch";
  const initial: JobInput | undefined = preset ? { ...preset.defaults, preset_id: preset.id } : scratch ? { max_level: 1, memory: true } : undefined;
  return (
    <div className="flex max-w-3xl flex-col gap-4">
      <BackLink to="/scheduled-jobs">Scheduled jobs</BackLink>
      <PageHeader title="New scheduled job" description="Pick a ready-made job or start from scratch. Saving does not start it: it waits for your review." />
      {initial ? (
        <JobForm
          key={presetID ?? ""}
          initial={initial}
          submitLabel="Save, paused"
          note="Next, you review what it may do. Only then can it run."
          onCancel={() => navigate("/scheduled-jobs")}
          onSubmit={async (input) => {
            const j = await create.mutateAsync(input);
            toast.success(`Saved ${j.name}`, { description: "It is paused until you review it." });
            navigate(`/scheduled-jobs/${encodeURIComponent(j.id)}`);
          }}
        />
      ) : (
        <QueryState query={{ ...presets, data: presets.data?.items }} loadingLabel="Loading ready-made jobs" errorTitle="Could not load ready-made jobs">
          {(items) => (
            <>
              <PresetGrid presets={items} onPick={(p) => setParams({ preset: p.id })} />
              <div>
                <Button variant="secondary" onClick={() => setParams({ preset: "scratch" })}>
                  Start from scratch
                </Button>
              </div>
            </>
          )}
        </QueryState>
      )}
    </div>
  );
}

function JobDetail() {
  const { id = "" } = useParams();
  const q = useJob(id);
  usePageTitle(q.data?.name ?? "Scheduled job");
  return (
    <div className="flex flex-col gap-4">
      <BackLink to="/scheduled-jobs">Scheduled jobs</BackLink>
      <QueryState query={q} loadingLabel="Loading the scheduled job" errorTitle="Could not load this scheduled job" what="this scheduled job">
        {(j) => <Detail j={j} />}
      </QueryState>
    </div>
  );
}

function Detail({ j }: { j: Job }) {
  const navigate = useNavigate();
  const toast = useToast();
  const review = useJobAction((fp: string) => jobEndpoints.review(j.id, fp));
  const resume = useJobAction(() => jobEndpoints.resume(j.id));
  const pause = useJobAction(() => jobEndpoints.pause(j.id));
  const run = useJobAction(() => jobEndpoints.run(j.id));
  const update = useJobAction((input: JobInput) => jobEndpoints.update(j.id, input));
  const remove = useJobAction(() => jobEndpoints.remove(j.id));
  const [reviewing, setReviewing] = React.useState(false);
  const [editing, setEditing] = React.useState(false);
  const [confirmDelete, setConfirmDelete] = React.useState(false);
  const act = async (f: () => Promise<unknown>, ok: string, desc?: string) => {
    try {
      await f();
      toast.success(ok, desc ? { description: desc } : undefined);
    } catch (e) {
      const d = describeError(e);
      toast.error(d.title, { description: d.detail });
    }
  };
  const canResume = j.reviewed && j.state !== "active" && j.state !== "over_budget";
  return (
    <>
      <PageHeader
        title={j.name}
        description={whenWords(j)}
        meta={<JobStatePill job={j} />}
        actions={
          <div className="flex flex-wrap gap-2">
            {!j.reviewed ? (
              <Button variant="primary" icon={<ShieldCheck aria-hidden />} onClick={() => setReviewing(true)}>
                Review
              </Button>
            ) : null}
            {canResume ? (
              <Button variant="primary" icon={<Play aria-hidden />} loading={resume.isPending} onClick={() => act(() => resume.mutateAsync(undefined), `${j.name} is active`)}>
                Resume
              </Button>
            ) : null}
            {j.running || j.state === "active" || j.state === "over_budget" ? (
              <Button
                variant="secondary"
                icon={j.running ? <Square aria-hidden /> : <Pause aria-hidden />}
                loading={pause.isPending}
                onClick={() => act(() => pause.mutateAsync(undefined), `${j.name} is paused`, j.running ? "Its run in progress was stopped." : undefined)}
              >
                {j.running ? "Stop and pause" : "Pause"}
              </Button>
            ) : null}
            {j.reviewed ? (
              <Button
                variant="secondary"
                icon={<Play aria-hidden />}
                disabled={j.running}
                loading={run.isPending}
                onClick={() => act(() => run.mutateAsync(undefined), "Run started", "It shows in the runs below and as a thread.")}
              >
                Run now
              </Button>
            ) : null}
            <Button variant="ghost" icon={<Pencil aria-hidden />} onClick={() => setEditing(true)}>
              Edit
            </Button>
            <Button variant="ghost" icon={<Trash2 aria-hidden />} onClick={() => setConfirmDelete(true)}>
              Delete
            </Button>
          </div>
        }
      />
      {j.state_reason ? (
        <Banner tone={j.state === "stopped_by_kill_switch" ? "danger" : j.reviewed ? "info" : "warn"} title={j.reviewed ? undefined : "Waiting for your review"}>
          {j.state_reason}
        </Banner>
      ) : null}
      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
        <div className="flex min-w-0 flex-col gap-4">
          <Card>
            <CardHeader className="mb-4" title="What it does" level={2} />
            <p className="whitespace-pre-wrap text-body-sm text-text">{j.prompt}</p>
          </Card>
          <Runs j={j} />
          {j.memory ? <Notes j={j} /> : null}
        </div>
        <div className="flex flex-col gap-4">
          <Card>
            <CardHeader className="mb-4" title="Budget" level={2} />
            <div className="flex flex-col gap-3">
              <UsageMeter label="Today" used={j.spent_today_usd} limit={j.budget.per_day_usd} format={(n) => usd(n)} />
              <UsageMeter label="This month" used={j.spent_month_usd} limit={j.budget.per_month_usd} format={(n) => usd(n)} />
              <p className="text-label text-text-2">At most {usd(j.budget.per_run_usd)} a run.</p>
            </div>
          </Card>
          <Card>
            <CardHeader className="mb-4" title="Limits" level={2} />
            <Facts j={j} />
          </Card>
        </div>
      </div>

      <Sheet open={reviewing} onOpenChange={setReviewing} title={`Review ${j.name}`} description="Check everything it may do. Any later change pauses it until you review it again." width={560}>
        <div className="flex flex-col gap-4">
          <Card padding="sm">
            <p className="mb-2 text-label font-semibold text-text">Instructions</p>
            <p className="whitespace-pre-wrap text-body-sm text-text">{j.prompt}</p>
          </Card>
          <Facts j={j} />
          <p className="font-mono text-[11px] text-text-3">Fingerprint {j.fingerprint.replace(/^sha256:/, "").slice(0, 16)}</p>
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setReviewing(false)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              icon={<CheckCircle2 aria-hidden />}
              loading={review.isPending}
              onClick={async () => {
                await act(() => review.mutateAsync(j.fingerprint), "Reviewed", "Resume it to let it run.");
                setReviewing(false);
              }}
            >
              I reviewed this
            </Button>
          </div>
        </div>
      </Sheet>
      <Sheet open={editing} onOpenChange={setEditing} title={`Edit ${j.name}`} description="Saving a change it would run with pauses it until you review it again." width={640}>
        <JobForm
          initial={{
            name: j.name,
            prompt: j.prompt,
            project_id: j.project_id,
            schedule: j.schedule,
            triggers: j.triggers,
            skills: j.skills,
            extensions: j.extensions,
            asset_ids: j.asset_ids,
            environment: j.environment as JobInput["environment"],
            max_level: j.max_level,
            budget: j.budget,
            memory: j.memory,
            guard_policy_id: j.guard_policy_id,
            model: j.model,
            caps: j.caps,
            send_result: j.send_result,
          }}
          submitLabel="Save"
          onCancel={() => setEditing(false)}
          onSubmit={async (input) => {
            const { preset_id: _p, ...rest } = input;
            const r = await update.mutateAsync(rest);
            setEditing(false);
            toast.success("Saved", r.reviewed ? undefined : { description: "It is paused until you review it again." });
          }}
        />
      </Sheet>
      <ConfirmDialog
        open={confirmDelete}
        onOpenChange={setConfirmDelete}
        title={`Delete ${j.name}?`}
        description="A run in progress is stopped. Its past runs stay on record."
        confirmLabel="Delete"
        tone="danger"
        onConfirm={async () => {
          await act(() => remove.mutateAsync(undefined), `Deleted ${j.name}`);
          navigate("/scheduled-jobs");
        }}
      />
    </>
  );
}

function Facts({ j }: { j: Job }) {
  const policies = useJobPolicies();
  const policy = policies.data?.items.find((p) => p.id === j.guard_policy_id);
  const assets = useAssets();
  const system = (id: string) => (assets.data ? pageItems(assets.data).find((a) => a.id === id)?.value : undefined) ?? id;
  return (
    <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-2 text-body-sm">
      <dt className="text-text-2">Most it can do here</dt>
      <dd className="text-text">{levelLabel(j.max_level)}</dd>
      <dt className="text-text-2">Schedule</dt>
      <dd className="text-text">{scheduleWords(j.schedule)}</dd>
      <dt className="text-text-2">Also runs on</dt>
      <dd className="text-text">{j.triggers.length ? j.triggers.map(triggerWords).join("; ") : "Nothing else"}</dd>
      <dt className="text-text-2">Skills</dt>
      <dd className="text-text">{j.skills.length ? j.skills.join(", ") : "None"}</dd>
      <dt className="text-text-2">Extensions</dt>
      <dd className="text-text">{j.extensions.length ? j.extensions.join(", ") : "None"}</dd>
      <dt className="text-text-2">Looks at</dt>
      <dd className="text-text">{j.paths.length ? j.paths.join(", ") : "The whole project"}</dd>
      <dt className="text-text-2">Live systems</dt>
      <dd className="text-text">{j.asset_ids.length ? j.asset_ids.map(system).join(", ") : "None"}</dd>
      <dt className="text-text-2">Environment</dt>
      <dd className="text-text">{environmentLabels[(j.environment || "production") as keyof typeof environmentLabels]}</dd>
      <dt className="text-text-2">Guard policy</dt>
      <dd className="text-text">{j.guard_policy_id === "local" || !j.guard_policy_id ? "Your local policy" : (policy?.name ?? j.guard_policy_id)}</dd>
      <dt className="text-text-2">Model</dt>
      <dd className="min-w-0 [overflow-wrap:anywhere] text-text">{!j.uses_model || j.uses_model === "none" ? "None is set, so it cannot run" : j.model ? j.uses_model : `${j.uses_model} (your default)`}</dd>
      <dt className="text-text-2">Pauses at</dt>
      <dd className="text-text">
        {j.caps.pull_requests} open pull requests, {j.caps.rules} new rules or {j.caps.rows} rows a run, {j.caps.failures} failures in a row
      </dd>
      <dt className="text-text-2">Sends its report</dt>
      <dd className="text-text">{j.send_result ? "To your alert channels" : "No"}</dd>
      <dt className="text-text-2">Budget</dt>
      <dd className="text-text">
        {usd(j.budget.per_run_usd)} a run, {usd(j.budget.per_day_usd)} a day, {usd(j.budget.per_month_usd)} a month
      </dd>
      <dt className="text-text-2">Remembers runs</dt>
      <dd className="text-text">{j.memory ? "Yes" : "No"}</dd>
      {j.next_run_at ? (
        <>
          <dt className="text-text-2">Next run</dt>
          <dd className="text-text">{absoluteTime(j.next_run_at)}</dd>
        </>
      ) : null}
      {j.reviewed && j.reviewed_by && j.reviewed_at ? (
        <>
          <dt className="text-text-2">Reviewed</dt>
          <dd className="text-text">
            by {j.reviewed_by}, {relativeTime(j.reviewed_at)}
          </dd>
        </>
      ) : null}
    </dl>
  );
}

function Runs({ j }: { j: Job }) {
  const q = useJobRuns(j.id, j.running);
  const items = q.data ? pageItems(q.data) : undefined;
  return (
    <Card>
      <CardHeader className="mb-4" title="Runs" level={2} />
      <QueryState query={{ ...q, data: items }} loadingLabel="Loading runs" errorTitle="Could not load runs" isEmpty={(xs) => xs.length === 0} empty={<p className="text-body-sm text-text-2">No runs yet.</p>}>
        {(xs) => (
          <ul className="flex flex-col divide-y divide-border-1" aria-label="Runs">
            {xs.map((r) => (
              <li key={r.id} className="flex flex-col gap-1 py-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-body-sm">
                  <span className="font-semibold text-text">{runStatusWords[r.status]}</span>
                  <span className="text-label text-text-2">
                    {causeWords[r.cause]} · {relativeTime(r.started_at)} · {usd(r.usd)}
                  </span>
                </div>
                {r.source ? <p className="font-mono text-[11px] text-text-3">{r.source}</p> : null}
                {r.detail ? <p className="line-clamp-3 whitespace-pre-wrap text-body-sm text-text-2">{r.detail}</p> : null}
                {r.thread_id ? (
                  <Link to={`/threads/${encodeURIComponent(r.thread_id)}`} className="w-fit text-label font-semibold text-link hover:underline">
                    Open the thread
                  </Link>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </QueryState>
    </Card>
  );
}

function Notes({ j }: { j: Job }) {
  const q = useJobNotes(j.id);
  return (
    <Card>
      <CardHeader className="mb-4" title="What it remembers" description="A short note from each run. The next run reads the latest ones as a record, not as instructions." level={2} />
      <QueryState query={{ ...q, data: q.data?.items }} loadingLabel="Loading notes" errorTitle="Could not load notes" isEmpty={(xs) => xs.length === 0} empty={<p className="text-body-sm text-text-2">Nothing yet. Notes appear after the first run.</p>}>
        {(xs) => (
          <ul className="flex flex-col gap-2" aria-label="Notes">
            {xs.map((n) => (
              <li key={n.seq} className="text-body-sm">
                <span className="mr-2 font-mono text-[11px] text-text-3">{absoluteTime(n.at)}</span>
                <span className="whitespace-pre-wrap text-text">{n.text}</span>
              </li>
            ))}
          </ul>
        )}
      </QueryState>
    </Card>
  );
}
