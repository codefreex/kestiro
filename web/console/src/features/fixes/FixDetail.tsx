import * as React from "react";
import { Link, useParams } from "react-router";
import { Banner, Button, CodeBlock, ConfirmDialog, DataTable, DiffViewer, EmptyState, ErrorState, LoadingState, PageHeader, RadioGroup, Tabs, useToast, type DataTableColumn } from "@kestiro/ui";
import { CircleAlert, CircleCheck, CircleMinus, ClipboardCheck, GitPullRequest, SearchX, Undo2 } from "lucide-react";
import { describeError, isApiError, useFinding, useFix, useFixDiff, useFixTests, useStatus, type Fix, type FixCandidate, type FixHistoryEntry, type TestRun } from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { absoluteTime, usd } from "../../lib/format";
import { plural, proofAfterWords } from "../../lib/words";
import { Facts, Pill, ProgressBar, Section, useCrumbs } from "../findings/parts";
import { useRefreshFix, useUndoFix } from "./api";
import { CandidateReview } from "./CandidateReview";
import { DeployCheckDialog } from "./DeployCheckDialog";
import { FixSteps } from "./FixSteps";
import { ACTIVE_FIX, fixPill, fixStatusText, originWords, splitDiff } from "./fixWords";
import { OpenPullDialog } from "./OpenPullDialog";
import { AfterDeploy, PullState, UndoState } from "./PullState";

type FixAction = NonNullable<Fix["actions"]>[number];

export default function FixDetail() {
  const { id = "" } = useParams();
  const q = useFix(id);
  const crumbs = useCrumbs([{ label: "Fixes", to: "/fixes" }, { label: q.data ? `Fix for ${q.data.finding_id}` : "Fix" }]);
  usePageTitle(q.data ? `Fix for ${q.data.finding_id}` : "Fix");

  if (q.isError && isApiError(q.error) && q.error.kind === "not_found") {
    return (
      <>
        <PageHeader title="Fix not found" breadcrumbs={crumbs} />
        <EmptyState icon={<SearchX />} title="There is no fix with this id" description="The link may be wrong. The fixes list shows every fix in this project." action={<Link to="/fixes" className="text-body-sm font-medium text-link">Go to Fixes</Link>} />
      </>
    );
  }
  return (
    <QueryState query={q} loadingLabel="Loading the fix" errorTitle="Could not load this fix" what="this fix">
      {(fix) => <FixView fix={fix} crumbs={crumbs} />}
    </QueryState>
  );
}

function FixView({ fix, crumbs }: { fix: Fix; crumbs: ReturnType<typeof useCrumbs> }) {
  const toast = useToast();
  const status = useStatus();
  const refresh = useRefreshFix();
  const undo = useUndoFix();
  const finding = useFinding(fix.finding_uid);
  const ranked = React.useMemo(() => [...fix.candidates].sort((a, b) => a.rank - b.rank), [fix.candidates]);
  const winner = ranked.find((c) => c.no === fix.chosen_candidate);
  const [chosen, setChosen] = React.useState<number | undefined>(winner?.no ?? ranked[0]?.no);
  const [opening, setOpening] = React.useState(false);
  const [undoing, setUndoing] = React.useState(false);
  const [checking, setChecking] = React.useState(false);
  React.useEffect(() => {
    if (chosen === undefined && ranked[0]) setChosen(winner?.no ?? ranked[0].no);
  }, [chosen, ranked, winner]);
  const candidate = ranked.find((c) => c.no === chosen);
  const active = ACTIVE_FIX.includes(fix.status);
  const can = (a: FixAction) => (fix.actions ?? []).includes(a);
  const steps = fix.steps ?? [];
  const history = fix.history ?? [];
  const request = fix.pr?.request_name ?? "pull request";
  const projectId = finding.data?.project_id ?? status.data?.project?.id;
  const usable = winner ?? (candidate && !candidate.discarded ? candidate : undefined);

  const onRefresh = async () => {
    try {
      await refresh.mutateAsync(fix.id);
    } catch (e) {
      const d = describeError(e);
      toast.show({ tone: "error", title: `Could not read the ${request}`, description: d.detail ?? d.title });
    }
  };
  // The dialog shows the error itself when this throws.
  const onUndo = async () => {
    const res = await undo.mutateAsync(fix.id);
    toast.show({ tone: "success", title: "Took the fix back", description: res.undo?.text });
  };

  return (
    <>
      <PageHeader
        breadcrumbs={crumbs}
        title={`Fix for ${fix.finding_id}`}
        meta={<Pill status={fixPill[fix.status]}>{fixStatusText(fix)}</Pill>}
        description={
          <Link to={`/findings/${encodeURIComponent(fix.finding_uid)}`} className="text-link">
            {fix.finding_title ? `${fix.finding_id} · ${fix.finding_title}` : `Open ${fix.finding_id}`}
          </Link>
        }
        actions={
          <>
            {can("undo") ? (
              <Button icon={<Undo2 />} onClick={() => setUndoing(true)}>
                Undo this fix
              </Button>
            ) : null}
            {fix.pr ? (
              <a
                href={fix.pr.url}
                target="_blank"
                rel="noreferrer noopener"
                className="inline-flex h-control-md items-center gap-2 rounded-control bg-primary px-3 text-body-sm font-medium text-on-primary no-underline hover:bg-primary-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus"
              >
                <GitPullRequest aria-hidden className="size-4" />
                {`View ${request} #${fix.pr.number}`}
                <span className="sr-only">(opens in a new tab)</span>
              </a>
            ) : can("open_pull_request") && usable ? (
              <Button variant="primary" icon={<GitPullRequest />} onClick={() => setOpening(true)}>
                Open a pull request
              </Button>
            ) : null}
          </>
        }
      />

      {active ? (
        <Banner tone="info" title={fixStatusText(fix)} className="mb-4">
          Kestiro is writing candidates and testing each one safely, away from your system. This page updates by itself.
          <ProgressBar value={undefined} label="Fix progress" className="mt-2 max-w-md" />
        </Banner>
      ) : null}
      {fix.status === "waiting_for_approval" ? (
        <Banner
          tone="warn"
          icon={<ClipboardCheck />}
          title="Waiting for approval to open the pull request"
          className="mb-4"
          action={
            fix.approval_id ? (
              <Link to={`/approvals/${encodeURIComponent(fix.approval_id)}`} className="text-label font-semibold text-link">
                Open the approval
              </Link>
            ) : undefined
          }
        >
          The automation level for this project asks a person first. If nobody decides in time, it is denied.
        </Banner>
      ) : null}
      {fix.status === "failed" || fix.status === "cancelled" ? (
        <ErrorState
          inline
          className="mb-4"
          title={fix.status === "failed" ? "No fix was found" : "The fix was stopped"}
          description={fix.error?.detail ?? fix.error?.title ?? "No candidate passed. Try again from the finding, or fix it by hand."}
          reference={fix.error?.request_id ? `Request ${fix.error.request_id}` : undefined}
        />
      ) : null}
      {fix.error && fix.status !== "failed" && fix.status !== "cancelled" ? (
        <Banner tone="warn" title="The last step did not work" className="mb-4">
          {fix.error.detail ?? fix.error.title}
        </Banner>
      ) : null}
      <UndoState fix={fix} />

      {active && steps.length ? (
        <Section title="What Kestiro is doing" id="fix-live" className="mb-4">
          <FixSteps steps={steps} live />
        </Section>
      ) : null}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[340px_minmax(0,1fr)]">
        <div className="flex min-w-0 flex-col gap-4">
          <Section title="Candidates" id="fix-candidates" description={ranked.length ? "Ranked by tests passed, proof replay and review score." : undefined}>
            {ranked.length === 0 ? (
              <p className="text-body-sm text-text-2">{active ? "No candidate is ready yet." : "This fix has no candidates."}</p>
            ) : (
              <RadioGroup
                aria-label="Candidate to review"
                value={chosen !== undefined ? String(chosen) : ""}
                onValueChange={(v) => setChosen(Number(v))}
                options={ranked.map((c) => ({ value: String(c.no), label: `Candidate ${c.no}${c.no === (winner?.no ?? ranked[0]!.no) && !c.discarded ? " (best)" : ""}`, description: <CandidateSummary c={c} /> }))}
              />
            )}
            <Facts
              items={[
                fix.package ? ["Package", fix.package] : null,
                fix.root_cause ? ["Root cause", fix.root_cause] : null,
                fix.spent_usd !== undefined ? ["Model cost", usd(fix.spent_usd)] : null,
                ["Started", absoluteTime(fix.created_at)],
                fix.origin ? ["Why", originWords[fix.origin]] : null,
                fix.branch && !fix.pr ? ["Local branch", <span className="font-mono text-[12px]">{fix.branch}</span>] : null,
                fix.published_branch && !fix.pr && !fix.undo ? ["On your code host", <span className="font-mono text-[12px]">{fix.published_branch}</span>] : null,
              ]}
            />
            {fix.notes?.length ? (
              <ul className="list-disc pl-5 text-label text-text-2">
                {fix.notes.map((n, i) => (
                  <li key={i} className="break-words">{n}</li>
                ))}
              </ul>
            ) : null}
          </Section>
          <PullState fix={fix} onRefresh={can("refresh") ? onRefresh : undefined} refreshing={refresh.isPending} />
          {(fix.status === "merged" || fix.production) && projectId ? <AfterDeploy fix={fix} onCheck={() => setChecking(true)} /> : null}
        </div>

        <div className="min-w-0">
          {candidate ? (
            <Tabs
              listClassName="overflow-x-auto overflow-y-hidden"
              aria-label={`Candidate ${candidate.no}`}
              items={[
                { value: "changes", label: "Changes", content: <CandidateDiff fixId={fix.id} no={candidate.no} /> },
                { value: "tests", label: "Tests", content: <CandidateTests fixId={fix.id} no={candidate.no} /> },
                { value: "review", label: "Review", content: <CandidateReview c={candidate} /> },
                ...(!active && steps.length ? [{ value: "steps", label: "Steps", content: <FixSteps steps={steps} /> }] : []),
                ...(history.length ? [{ value: "history", label: "History", content: <History list={history} /> }] : []),
              ]}
            />
          ) : active ? null : steps.length ? (
            <Section title="What Kestiro did" id="fix-steps">
              <FixSteps steps={steps} />
            </Section>
          ) : (
            <EmptyState framed level={3} icon={<GitPullRequest />} title="Choose a candidate" description="Its changes and test results show here." />
          )}
        </div>
      </div>

      {usable ? <OpenPullDialog fix={fix} candidateNo={usable.no} open={opening} onOpenChange={setOpening} /> : null}
      {projectId ? <DeployCheckDialog projectId={projectId} finding={fix.finding_id} open={checking} onOpenChange={setChecking} /> : null}
      <ConfirmDialog
        open={undoing}
        onOpenChange={setUndoing}
        title="Undo this fix?"
        description={
          fix.status === "merged"
            ? `Kestiro opens a ${request} that puts the files back as they were. The flaw comes back when somebody merges it.`
            : fix.pr
              ? `Kestiro closes the ${request}. Nothing was merged, so your main branch does not change.`
              : fix.published_branch
                ? `Kestiro deletes the local branch with this fix. The branch ${fix.published_branch} stays on your code host: delete it there if nobody needs it.`
                : "Kestiro deletes the local branch with this fix. Nothing was sent to your code host."
        }
        undoNote={fix.status === "merged" ? "Nothing changes on your main branch until a person merges it." : "You can make the fix again from the finding."}
        confirmLabel="Undo this fix"
        confirmingLabel="Undoing…"
        onConfirm={onUndo}
      />
    </>
  );
}

function History({ list }: { list: FixHistoryEntry[] }) {
  return (
    <ol aria-label="History of this fix" className="flex flex-col">
      {[...list].reverse().map((h, i) => (
        <li key={i} className="border-b border-border-1 py-2 text-body-sm last:border-b-0">
          <p className="break-words text-text">{h.text}</p>
          <p className="text-label text-text-2">{`${h.actor}, ${absoluteTime(h.at)}`}</p>
        </li>
      ))}
    </ol>
  );
}

function CandidateSummary({ c }: { c: FixCandidate }) {
  const t = c.tests;
  return (
    <span className="flex flex-col gap-0.5">
      <span className="text-text">{c.summary}</span>
      <span>
        {`${plural(c.files_changed, "file")} changed`}
        {c.lines_added !== undefined ? `, +${c.lines_added}` : ""}
        {c.lines_removed !== undefined ? ` −${c.lines_removed}` : ""}
      </span>
      <span>{t.status === "not_run" ? "No tests ran" : t.status === "running" ? "Tests running" : `Tests: ${t.passed} passed, ${t.failed} failed${t.skipped ? `, ${t.skipped} skipped` : ""}`}</span>
      {c.proof_after ? <span>{c.shown_by === "own_check" && c.proof_after === "blocked" ? "Kestiro's own check does not find the flaw any more" : proofAfterWords[c.proof_after]}</span> : null}
      {c.verifier_score !== undefined ? <span>{`Review score ${Math.round(c.verifier_score * 100)} in 100`}</span> : null}
      {c.shown_by === "none" ? <span>No test shows that it works</span> : null}
      {c.discarded ? <span>Cannot be used</span> : null}
    </span>
  );
}

function CandidateDiff({ fixId, no }: { fixId: string; no: number }) {
  const q = useFixDiff(fixId, no);
  const [layout, setLayout] = React.useState<"unified" | "split">("unified");
  const [viewed, setViewed] = React.useState<Record<string, boolean>>({});
  return (
    <QueryState query={q} loadingLabel="Loading the changes" errorTitle="Could not load the changes" isEmpty={(d) => splitDiff(d).length === 0} empty={<p className="text-body-sm text-text-2">This candidate changes no files.</p>}>
      {(diff) => {
        const files = splitDiff(diff);
        return (
          <div className="flex flex-col gap-3">
            {files.map((d, i) => (
              <DiffViewer
                key={i}
                diff={d}
                layout={layout}
                onLayoutChange={setLayout}
                position={files.length > 1 ? { index: i + 1, total: files.length } : undefined}
                viewed={viewed[i] ?? false}
                onViewedChange={(v) => setViewed((p) => ({ ...p, [i]: v }))}
              />
            ))}
          </div>
        );
      }}
    </QueryState>
  );
}

type TestCase = TestRun["cases"][number];
const caseIcon = (s: string | undefined) =>
  s === "passed" ? <CircleCheck aria-hidden className="size-3.5 text-success" /> : s === "failed" ? <CircleAlert aria-hidden className="size-3.5 text-critical" /> : <CircleMinus aria-hidden className="size-3.5 text-text-2" />;
const caseWords: Record<string, string> = { passed: "Passed", failed: "Failed", skipped: "Skipped", not_run: "Not run" };

function CaseStatus({ s }: { s: string | undefined }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      {caseIcon(s)}
      {s ? caseWords[s] ?? s : "Not run"}
    </span>
  );
}

function CandidateTests({ fixId, no }: { fixId: string; no: number }) {
  const q = useFixTests(fixId, no);
  return (
    <QueryState query={q} loadingLabel="Loading test results" errorTitle="Could not load the test results">
      {(run) => {
        if (run.status === "running") return <LoadingState loading label="Tests are running" />;
        if (run.status === "not_run") return <p className="text-body-sm text-text-2">No tests ran for this candidate.</p>;
        const columns: DataTableColumn<TestCase>[] = [
          { id: "name", header: "Test", mono: true, cell: (c) => <span title={c.message ?? c.name}>{c.name}</span> },
          ...(run.baseline ? [{ id: "before", header: "Before the fix", width: 140, cell: (c: TestCase) => <CaseStatus s={c.baseline_status} /> }] : []),
          { id: "after", header: "After the fix", width: 140, cell: (c) => <CaseStatus s={c.status} /> },
        ];
        return (
          <div className="flex flex-col gap-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Section title="Before the fix" id={`tests-before-${no}`}>
                {run.baseline ? (
                  <p className="text-body-sm text-text">{`${run.baseline.passed} passed, ${run.baseline.failed} failed${run.baseline.skipped ? `, ${run.baseline.skipped} skipped` : ""}`}</p>
                ) : (
                  <p className="text-body-sm text-text-2">The tests were not run on the code before the change.</p>
                )}
              </Section>
              <Section title="After the fix" id={`tests-after-${no}`}>
                <p className="text-body-sm text-text">{`${run.passed} passed, ${run.failed} failed${run.skipped ? `, ${run.skipped} skipped` : ""}`}</p>
              </Section>
            </div>
            {run.command ? <p className="text-label text-text-2">{`Ran: `}<code className="font-mono">{run.command}</code></p> : null}
            {run.cases.length > 0 ? <DataTable aria-label="Test results" rows={run.cases} columns={columns} getRowId={(c) => c.name} density="compact" /> : null}
            {run.log ? (
              <details>
                <summary className="cursor-pointer text-body-sm text-link">Show the test log</summary>
                <CodeBlock className="mt-2" code={run.log} label="Test log" maxHeight={320} />
              </details>
            ) : null}
          </div>
        );
      }}
    </QueryState>
  );
}

