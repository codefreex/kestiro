import * as React from "react";
import { Link, Route, Routes, useNavigate, useSearchParams } from "react-router";
import { Badge, Banner, Button, Card, Checkbox, ConfirmDialog, Dialog, EmptyState, Field, IconButton, Input, PageHeader, Select, Tabs, useToast } from "@kestiro/ui";
import { ClipboardList, Eye, FileSearch, Play, Plus, Repeat, Trash2 } from "lucide-react";
import { describeError } from "../../api";
import { routeById } from "../../app/routeMeta";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { relativeTime } from "../../lib/format";
import { plural } from "../../lib/words";
import { When } from "../protect/parts";
import {
  useAddSchedule,
  useAddTool,
  usePlanTests,
  useProtectionTestRuns,
  useProtectionTests,
  useRemoveSchedule,
  useRemoveTool,
  useRunPlan,
  type PlanRequest,
  type ProtectionTest,
  type ProtectionTestOverview,
  type ProtectionTestPlan,
  type ProtectionTestRun,
  type ProtectionTestStep,
} from "./api";
import { LimitsView } from "./LimitsView";
import { RunPage } from "./RunPage";
import { AreaIcon, RunSummary, Section, Techniques } from "./parts";

/**
 * /protection-tests: harmless tests that show whether each protection layer notices and stops an
 * attack, their results and schedules, and the wrong-alarm limits. /protection-tests/:id is one run.
 */
export default function ProtectionTestsPage() {
  return (
    <Routes>
      <Route index element={<Home />} />
      <Route path=":runId" element={<RunPage />} />
    </Routes>
  );
}

type TabId = "tests" | "limits";

function Home() {
  const meta = routeById("protection-tests");
  usePageTitle(meta.title);
  const [params, setParams] = useSearchParams();
  const tab: TabId = params.get("tab") === "limits" ? "limits" : "tests";
  return (
    <div className="flex flex-col gap-6">
      <PageHeader title={meta.title} description={meta.description} />
      <Tabs<TabId>
        aria-label="Protection tests"
        value={tab}
        onValueChange={(v) => setParams(v === "limits" ? { tab: "limits" } : {}, { replace: true })}
        panelClassName="pt-6"
        items={[
          { value: "tests", label: "Tests", content: <TestsView /> },
          { value: "limits", label: "Wrong alarms", content: <LimitsView /> },
        ]}
      />
    </div>
  );
}

function TestsView() {
  const q = useProtectionTests();
  const [plan, setPlan] = React.useState<ProtectionTestPlan | null>(null);
  return (
    <div className="flex flex-col gap-8">
      <QueryState query={q} loadingLabel="Loading protection tests" errorTitle="Could not load the protection tests" what="the protection tests">
        {(o) => (
          <>
            <Setup overview={o} onPlan={setPlan} />
            {plan ? <PlanView plan={plan} onDone={() => setPlan(null)} /> : <Catalogue tests={o.tests} />}
            <Runs />
            <Schedules overview={o} />
            <Tools overview={o} />
          </>
        )}
      </QueryState>
    </div>
  );
}

/* ------------------------------------------------------------------ setup */

const NOTHING = "";

function Setup({ overview, onPlan }: { overview: ProtectionTestOverview; onPlan: (p: ProtectionTestPlan) => void }) {
  const [web, setWeb] = React.useState(NOTHING);
  const [layer, setLayer] = React.useState<"edge" | "app">("edge");
  const [production, setProduction] = React.useState(false);
  const [destination, setDestination] = React.useState("");
  const [tools, setTools] = React.useState<string[]>([]);
  const plan = usePlanTests();
  const place = overview.places.find((p) => p.address === web);
  const problem = plan.error ? describeError(plan.error) : null;
  const make = () => {
    const body: PlanRequest = {};
    if (web) Object.assign(body, { web, web_layer: layer, production: !!place?.production && production });
    if (destination.trim()) body.destination = destination.trim();
    if (tools.length) body.tools = tools;
    plan.mutate(body, { onSuccess: onPlan });
  };
  return (
    <Section id="setup-title" title="What to test" about="Tests on this computer need nothing more. Add a website to test the protection in front of it. Only websites that you registered and verified are offered.">
      <Card className="flex flex-col gap-4">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Field
            label="Website"
            optional
            description={
              overview.places.length === 0 ? (
                <>
                  No verified website yet.{" "}
                  <Link className="text-link underline underline-offset-2" to="/assets">
                    Add one under Assets
                  </Link>
                  .
                </>
              ) : (
                "The tests send a few requests with harmless marker text."
              )
            }
          >
            <Select
              value={web}
              onValueChange={(v) => setWeb(v ?? NOTHING)}
              options={[{ value: NOTHING, label: "Only this computer" }, ...overview.places.map((p) => ({ value: p.address, label: p.production ? `${p.address} (production)` : p.address }))]}
            />
          </Field>
          {web ? (
            <Field label="Protected by" description="The layer that should act on these requests.">
              <Select
                value={layer}
                onValueChange={(v) => setLayer(v ?? "edge")}
                options={[
                  { value: "edge", label: "Protection in front of the app" },
                  { value: "app", label: "Library inside the app" },
                ]}
              />
            </Field>
          ) : null}
          <Field label="Address that must not be reachable" optional description="Your own server that this computer should be blocked from, for example http://10.0.0.5:9000.">
            <Input value={destination} onChange={(e) => setDestination(e.target.value)} placeholder="http://" spellCheck={false} autoCapitalize="none" />
          </Field>
        </div>
        {place?.production ? (
          <Checkbox
            checked={production}
            onCheckedChange={setProduction}
            label="Test this production website"
            description="Each test is a single request. Your visitors notice nothing, but the requests show up in your logs."
          />
        ) : null}
        {overview.tools.length ? (
          <fieldset className="flex flex-col gap-2">
            <legend className="pb-1 text-label font-semibold text-text">Also check these tools</legend>
            {overview.tools.map((t) => (
              <Checkbox key={t.id} label={t.name} checked={tools.includes(t.id)} onCheckedChange={(on) => setTools((all) => (on ? [...all, t.id] : all.filter((x) => x !== t.id)))} />
            ))}
          </fieldset>
        ) : null}
        {problem ? (
          <Banner tone="danger" title={problem.title}>
            {problem.detail}
          </Banner>
        ) : null}
        <div className="flex flex-wrap items-center gap-3">
          <Button variant="primary" icon={<ClipboardList aria-hidden />} loading={plan.isPending} loadingLabel="Making the plan…" disabled={!!place?.production && !production} onClick={make}>
            Make a plan
          </Button>
          <p className="text-label font-normal text-text-2">A plan sends nothing. You see every test before it runs.</p>
        </div>
      </Card>
    </Section>
  );
}

/* ------------------------------------------------------------------ plan */

function TestRow({ test, children }: { test: ProtectionTest; children?: React.ReactNode }) {
  return (
    <li className="flex items-start gap-3 border-b border-border-1 px-4 py-3 last:border-b-0">
      <AreaIcon area={test.area} />
      <div className="flex min-w-0 flex-1 flex-col gap-1">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="text-body-sm font-semibold text-text">{test.title}</h3>
          {test.normal ? <Badge tone="outline">Ordinary use</Badge> : null}
        </div>
        {children ?? <p className="text-body-sm text-text-2">{test.does}</p>}
      </div>
    </li>
  );
}

function StepFacts({ step }: { step: ProtectionTestStep }) {
  return (
    <>
      <p className="text-body-sm text-text-2">{step.does}</p>
      <p className="text-body-sm text-text">{step.expect_text}</p>
      <p className="text-label font-normal break-words text-text-2">
        On {step.target === "This computer" ? "this computer" : step.target}. {step.clean_up}
      </p>
      <Techniques items={step.techniques} />
    </>
  );
}

function PlanView({ plan, onDone }: { plan: ProtectionTestPlan; onDone: () => void }) {
  const run = useRunPlan();
  const navigate = useNavigate();
  const [repeat, setRepeat] = React.useState(false);
  const will = plan.steps.filter((s) => s.will_run);
  const wont = plan.steps.filter((s) => !s.will_run);
  const problem = run.error ? describeError(run.error) : null;
  const ref = React.useRef<HTMLHeadingElement>(null);
  React.useEffect(() => ref.current?.focus(), [plan.id]);
  return (
    <section aria-labelledby="plan-title" className="flex animate-k-in flex-col gap-3 motion-reduce:animate-none">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h2 id="plan-title" ref={ref} tabIndex={-1} className="text-heading text-text outline-none">
            {will.length === 0 ? "No test can run here" : `${plural(will.length, "test")} will run`}
          </h2>
          <p className="max-w-[72ch] text-body-sm text-text-2">Nothing was sent yet. The plan can be used once, {relativeTime(plan.expires_at)} at the latest. Stop agents ends a run at any time.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button variant="ghost" onClick={onDone}>
            Discard the plan
          </Button>
          <Button icon={<Repeat aria-hidden />} disabled={will.length === 0} onClick={() => setRepeat(true)}>
            Repeat these tests
          </Button>
          <Button
            variant="primary"
            icon={<Play aria-hidden />}
            disabled={will.length === 0}
            loading={run.isPending}
            loadingLabel="Starting…"
            onClick={() => run.mutate(plan.id, { onSuccess: (r) => navigate(`/protection-tests/${encodeURIComponent(r.id)}`) })}
          >
            Run {plural(will.length, "test")}
          </Button>
        </div>
      </div>
      {problem ? (
        <Banner tone="danger" title={problem.title}>
          {problem.detail}
        </Banner>
      ) : null}
      {plan.notes?.length ? (
        <ul className="flex max-w-[92ch] list-disc flex-col gap-1 pl-5 text-body-sm text-text-2">
          {plan.notes.map((n) => (
            <li key={n}>{n}</li>
          ))}
        </ul>
      ) : null}
      {will.length ? (
        <Card padding="none">
          <ol aria-label="Tests that will run">
            {will.map((s, i) => (
              <TestRow key={`${s.id}${s.control ?? ""}${i}`} test={s}>
                <StepFacts step={s} />
              </TestRow>
            ))}
          </ol>
        </Card>
      ) : null}
      {wont.length ? (
        <details className="group">
          <summary className="w-fit cursor-pointer rounded-control text-body-sm font-semibold text-link focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus">
            {plural(wont.length, "test")} will not run
          </summary>
          <Card padding="none" className="mt-3">
            <ul aria-label="Tests that will not run">
              {wont.map((s, i) => (
                <TestRow key={`${s.id}${i}`} test={s}>
                  <p className="text-body-sm text-text-2">{s.why_not}</p>
                </TestRow>
              ))}
            </ul>
          </Card>
        </details>
      ) : null}
      <RepeatDialog open={repeat} onOpenChange={setRepeat} plan={plan} onDone={onDone} />
    </section>
  );
}

const everyOptions = [
  { value: "3600", label: "Every hour" },
  { value: "21600", label: "Every 6 hours" },
  { value: "86400", label: "Every day" },
  { value: "604800", label: "Every week" },
];

function RepeatDialog({ open, onOpenChange, plan, onDone }: { open: boolean; onOpenChange: (o: boolean) => void; plan: ProtectionTestPlan; onDone: () => void }) {
  const add = useAddSchedule();
  const toast = useToast();
  const [name, setName] = React.useState("");
  const [every, setEvery] = React.useState("86400");
  const problem = add.error ? describeError(add.error) : null;
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Repeat these tests"
      description="They run while this console, or another Kestiro program that stays open, is running. A layer that was switched off or stopped working then becomes a finding."
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button
            variant="primary"
            loading={add.isPending}
            loadingLabel="Saving…"
            disabled={!name.trim()}
            onClick={() =>
              add.mutate(
                { plan_id: plan.id, name: name.trim(), every_seconds: Number(every) },
                {
                  onSuccess: (s) => {
                    onOpenChange(false);
                    onDone();
                    toast.show({ tone: "success", title: `${s.name} is set up`, description: "The first run starts at the next look, within a minute." });
                  },
                },
              )
            }
          >
            Repeat the tests
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <Field label="Name" required>
          <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="Every night" />
        </Field>
        <Field label="How often">
          <Select value={every} onValueChange={(v) => setEvery(v ?? "86400")} options={everyOptions} />
        </Field>
        {problem ? (
          <Banner tone="danger" title={problem.title}>
            {problem.detail}
          </Banner>
        ) : null}
      </div>
    </Dialog>
  );
}

function Catalogue({ tests }: { tests: ProtectionTest[] }) {
  return (
    <Section id="catalogue-title" title="What the tests do" about="Each test is one small harmless action. None contains harmful code, changes your data or stays on your system.">
      <Card padding="none">
        <ul aria-label="All protection tests">
          {tests.map((t) => (
            <TestRow key={t.id} test={t} />
          ))}
        </ul>
      </Card>
    </Section>
  );
}

/* ------------------------------------------------------------------ earlier runs */

function RunRow({ run }: { run: ProtectionTestRun }) {
  return (
    <li className="border-b border-border-1 last:border-b-0">
      <Link
        to={`/protection-tests/${encodeURIComponent(run.id)}`}
        className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 px-4 py-3 hover:bg-hover focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-focus"
      >
        <span className="text-body-sm text-text">
          <When iso={run.started_at} />
          <span className="text-text-2">{run.schedule_id ? " · on a schedule" : ` · ${run.started_by}`}</span>
        </span>
        <RunSummary run={run} />
      </Link>
    </li>
  );
}

function Runs() {
  const q = useProtectionTestRuns();
  return (
    <Section id="runs-title" title="Results" about="Each result is signed, so you can show it to an auditor.">
      <Card padding="none">
        <QueryState
          query={{ ...q, data: q.data?.items }}
          loadingLabel="Loading results"
          errorTitle="Could not load the results"
          what="the results"
          isEmpty={(xs) => xs.length === 0}
          empty={<EmptyState level={3} icon={<FileSearch />} title="No tests have run yet" description="Make a plan above, look at it, and run it." command="kestiro coverage test plan" />}
        >
          {(xs) => (
            <ul aria-label="Runs">
              {xs.map((r) => (
                <RunRow key={r.id} run={r} />
              ))}
            </ul>
          )}
        </QueryState>
      </Card>
    </Section>
  );
}

/* ------------------------------------------------------------------ schedules and other tools */

function everyWords(s: number): string {
  const known = everyOptions.find((o) => Number(o.value) === s);
  if (known) return known.label;
  if (s % 86400 === 0) return `Every ${s / 86400} days`;
  if (s % 3600 === 0) return `Every ${s / 3600} hours`;
  return `Every ${Math.round(s / 60)} minutes`;
}

function Schedules({ overview }: { overview: ProtectionTestOverview }) {
  const remove = useRemoveSchedule();
  if (!overview.schedules.length) return null;
  return (
    <Section id="schedules-title" title="Repeated tests" about="A layer that stops working between two runs becomes a finding.">
      <Card padding="none">
        <ul aria-label="Repeated tests">
          {overview.schedules.map((s) => (
            <li key={s.id} className="flex items-start justify-between gap-3 border-b border-border-1 px-4 py-3 last:border-b-0">
              <div className="min-w-0">
                <p className="text-body-sm font-semibold break-words text-text">{s.name}</p>
                <p className="text-label font-normal text-text-2">
                  {everyWords(s.every_seconds)} · next {relativeTime(s.next_at)}
                  {s.last_run ? (
                    <>
                      {" · "}
                      <Link className="text-link underline underline-offset-2" to={`/protection-tests/${encodeURIComponent(s.last_run)}`}>
                        last result
                      </Link>
                    </>
                  ) : null}
                </p>
                {s.last_note ? <p className="text-body-sm break-words text-text">{s.last_note}</p> : null}
              </div>
              <ConfirmDialog
                trigger={<IconButton variant="ghost" label={`Remove ${s.name}`} icon={<Trash2 aria-hidden />} />}
                title={`Stop repeating ${s.name}?`}
                description="The earlier results stay."
                confirmLabel="Stop repeating"
                confirmingLabel="Removing…"
                onConfirm={async () => {
                  await remove.mutateAsync(s.id);
                }}
              />
            </li>
          ))}
        </ul>
      </Card>
    </Section>
  );
}

function Tools({ overview }: { overview: ProtectionTestOverview }) {
  const remove = useRemoveTool();
  const [open, setOpen] = React.useState(false);
  return (
    <Section
      id="tools-title"
      title="Your other security tools"
      about="Kestiro can check that a tool such as Falco, osquery or an endpoint sensor notices the tests too. It reads what the tool adds to its log during a test, and nothing else."
      action={
        <Button icon={<Plus aria-hidden />} onClick={() => setOpen(true)}>
          Add a tool
        </Button>
      }
    >
      {overview.tools.length ? (
        <Card padding="none">
          <ul aria-label="Your other security tools">
            {overview.tools.map((t) => (
              <li key={t.id} className="flex items-center gap-3 border-b border-border-1 px-4 py-3 last:border-b-0">
                <span aria-hidden className="flex size-7 shrink-0 items-center justify-center rounded-menu bg-hover text-text-2 [&_svg]:size-4">
                  <Eye />
                </span>
                <div className="min-w-0 flex-1">
                  <p className="text-body-sm font-semibold text-text">{t.name}</p>
                  <p className="font-mono text-label font-normal break-all text-text-2">{t.log_path}</p>
                </div>
                <ConfirmDialog
                  trigger={<IconButton variant="ghost" label={`Remove ${t.name}`} icon={<Trash2 aria-hidden />} />}
                  title={`Remove ${t.name} from the tests?`}
                  description="The tool itself is not touched."
                  confirmLabel="Remove tool"
                  confirmingLabel="Removing…"
                  onConfirm={async () => {
                    await remove.mutateAsync(t.id);
                  }}
                />
              </li>
            ))}
          </ul>
        </Card>
      ) : null}
      <AddToolDialog open={open} onOpenChange={setOpen} />
    </Section>
  );
}

function AddToolDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const add = useAddTool();
  const [name, setName] = React.useState("");
  const [path, setPath] = React.useState("");
  const problem = add.error ? describeError(add.error) : null;
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Add a security tool"
      description="Name the file the tool writes its alerts to on this computer."
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button
            variant="primary"
            loading={add.isPending}
            loadingLabel="Adding…"
            disabled={!name.trim() || !path.trim()}
            onClick={() =>
              add.mutate(
                { name: name.trim(), log_path: path.trim() },
                {
                  onSuccess: () => {
                    onOpenChange(false);
                    setName("");
                    setPath("");
                  },
                },
              )
            }
          >
            Add tool
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <Field label="Name" required>
          <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="Falco" />
        </Field>
        <Field label="Log file" required description="The full path, for example /var/log/falco.json.">
          <Input value={path} onChange={(e) => setPath(e.target.value)} spellCheck={false} autoCapitalize="none" className="font-mono" />
        </Field>
        {problem ? (
          <Banner tone="danger" title={problem.title}>
            {problem.detail}
          </Banner>
        ) : null}
      </div>
    </Dialog>
  );
}
