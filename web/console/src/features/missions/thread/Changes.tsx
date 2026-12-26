import * as React from "react";
import { useQueries } from "@tanstack/react-query";
import { Badge, Banner, Button, ConfirmDialog, EmptyState, Select, cn, parseUnifiedDiff, usePersistentState, useToast, type DiffHunk } from "@kestiro/ui";
import { Check, CircleCheck, CircleX, ExternalLink, FileDiff, GitBranch, GitPullRequest, Undo2, X } from "lucide-react";
import { describeError, endpoints, pageItems, qk, useFix, useFixDiff, useFixes, useFixTests, useOpenFixPullRequest, type Fix, type FixSummary } from "../../../api";
import { fixStatusWords, plural } from "../../../lib/words";
import type { MissionDetail } from "../api/types";
import { splitDiff } from "./summary";

const focusRing = "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus";

export type Decision = "keep" | "drop";
export type Decisions = Record<string, Decision>;

/** Review decisions per change, kept on this computer until the fix changes. */
export function useDecisions(fixId: string | undefined, candidateNo: number | undefined) {
  const [all, setAll] = usePersistentState<Record<string, Decisions>>("kestiro.thread.review", {});
  const key = fixId && candidateNo ? `${fixId}#${candidateNo}` : "";
  const decisions = (key && all[key]) || {};
  const set = React.useCallback(
    (hunkKey: string, d: Decision | null) => {
      if (!key) return;
      const next = { ...(all[key] ?? {}) };
      if (d) next[hunkKey] = d;
      else delete next[hunkKey];
      setAll({ ...all, [key]: next });
    },
    [all, key, setAll],
  );
  return { decisions, set };
}

export function hunkKey(path: string, i: number) {
  return `${path}::${i}`;
}

/** The thread's fixes: fixes of the findings the thread recorded or worked on. */
export function useThreadFixes(d: MissionDetail): FixSummary[] {
  const fixes = useFixes({ limit: 200 });
  const ids = new Set(d.findings.map((f) => f.id));
  return pageItems(fixes.data).filter((f) => ids.has(f.finding_id));
}

function HunkView({ h, decision, onDecide, focused, path, index }: { h: DiffHunk; decision?: Decision; onDecide: (d: Decision | null) => void; focused?: boolean; path: string; index: number }) {
  return (
    <div className={cn("overflow-hidden rounded-control border border-border-1", decision === "drop" && "opacity-60", focused && "outline-2 outline-focus")} data-testid="hunk">
      <div className="flex items-center gap-2 border-b border-border-1 bg-[var(--ws-surface-2)] py-1 pr-1 pl-2">
        <code className="min-w-0 flex-1 truncate font-mono text-[11px] text-text-3">{h.header}</code>
        {decision ? (
          <>
            <Badge tone={decision === "keep" ? "success" : "outline"}>{decision === "keep" ? "Kept" : "Dropped"}</Badge>
            <Button size="sm" variant="ghost" icon={<Undo2 />} onClick={() => onDecide(null)} aria-label={`Undo the decision on change ${index + 1} in ${path}`}>
              Undo
            </Button>
          </>
        ) : (
          <>
            <Button size="sm" variant="ghost" icon={<Check />} onClick={() => onDecide("keep")} aria-label={`Keep change ${index + 1} in ${path}`}>
              Keep
            </Button>
            <Button size="sm" variant="ghost" icon={<X />} onClick={() => onDecide("drop")} aria-label={`Drop change ${index + 1} in ${path}`}>
              Drop
            </Button>
          </>
        )}
      </div>
      <pre className="overflow-x-auto py-1 font-mono text-[12px] leading-[18px]">
        {h.lines.map((l, i) => (
          <div
            key={i}
            className={cn(
              "flex min-w-fit gap-2 px-2",
              l.kind === "add" && "bg-[var(--k-diff-add)]",
              l.kind === "del" && "bg-[var(--k-diff-del)]",
              decision === "drop" && l.kind !== "context" && "line-through",
            )}
          >
            <span aria-hidden className="w-8 shrink-0 text-right text-text-3 select-none">
              {l.newNumber ?? l.oldNumber ?? ""}
            </span>
            <span aria-hidden className="w-3 shrink-0 text-text-3 select-none">
              {l.kind === "add" ? "+" : l.kind === "del" ? "−" : " "}
            </span>
            <span className="sr-only">{l.kind === "add" ? "Added: " : l.kind === "del" ? "Removed: " : ""}</span>
            <span className="whitespace-pre text-text">{l.text}</span>
          </div>
        ))}
      </pre>
    </div>
  );
}

/** Attempts of the fix (1, 2, 3) and which of them changed each file, with their tests. */
function Timeline({ fix, file }: { fix: Fix; file: string }) {
  const diffs = useQueries({
    queries: fix.candidates.map((c) => ({
      queryKey: qk.fixes.diff(fix.id, c.no),
      queryFn: ({ signal }: { signal: AbortSignal }) => endpoints.fixes.diff(fix.id, c.no, { signal }),
      staleTime: 60_000,
    })),
  });
  return (
    <ol className="flex flex-wrap items-center gap-1.5" aria-label={`Attempts that changed ${file}`}>
      {fix.candidates.map((c, i) => {
        const part = diffs[i]?.data ? splitDiff(diffs[i]!.data!).find((x) => x.path === file) : undefined;
        const p = part ? parseUnifiedDiff(part.diff) : undefined;
        const passed = c.tests.status === "passed";
        const chosen = fix.chosen_candidate === c.no;
        return (
          <li key={c.no} className="flex items-center gap-1.5">
            {i > 0 ? <span aria-hidden className="h-px w-3 bg-border-2" /> : null}
            <span
              className={cn("inline-flex items-center gap-1 rounded-pill border px-2 py-0.5 text-[11px] leading-4", chosen ? "border-border-3 text-text" : "border-border-1 text-text-2", !part && "opacity-60")}
              title={c.summary}
            >
              {passed ? <CircleCheck aria-hidden className="size-3 text-success" /> : <CircleX aria-hidden className="size-3 text-critical" />}
              {`Attempt ${c.no}`}
              {p ? <span className="font-mono text-text-3">{`+${p.additions} −${p.deletions}`}</span> : <span className="text-text-3">{diffs[i]?.isPending ? "…" : "no change here"}</span>}
              <span className="sr-only">{`, tests ${passed ? "passed" : c.tests.status}${chosen ? ", chosen" : ""}`}</span>
            </span>
          </li>
        );
      })}
    </ol>
  );
}

function FixChanges({ fixId, onAskRedo }: { fixId: string; onAskRedo: (text: string) => Promise<unknown> }) {
  const toast = useToast();
  const q = useFix(fixId);
  const fix = q.data;
  const cand = fix?.candidates.find((c) => c.no === fix.chosen_candidate) ?? fix?.candidates[0];
  const diff = useFixDiff(fix?.id, cand?.no);
  const tests = useFixTests(fix?.id, cand?.no);
  const openPr = useOpenFixPullRequest();
  const { decisions, set } = useDecisions(fix?.id, cand?.no);
  const [confirm, setConfirm] = React.useState(false);
  const files = React.useMemo(() => (diff.data ? splitDiff(diff.data).map((f) => ({ ...f, parsed: parseUnifiedDiff(f.diff) })) : []), [diff.data]);
  if (!fix) return <p className="text-body-sm text-text-2">{q.isError ? "Could not load this change." : "Loading the change…"}</p>;
  const adds = files.reduce((n, f) => n + f.parsed.additions, 0);
  const dels = files.reduce((n, f) => n + f.parsed.deletions, 0);
  const total = files.reduce((n, f) => n + f.parsed.hunks.length, 0);
  const dropped = Object.entries(decisions).filter(([, d]) => d === "drop");
  const decided = Object.keys(decisions).length;

  const decide = (k: string, d: Decision | null, label: string) => {
    const before = decisions[k] ?? null;
    set(k, d);
    if (d) toast.show({ title: d === "keep" ? `Kept ${label}` : `Dropped ${label}`, undo: () => set(k, before), undoneTitle: "Put the decision back" });
  };
  const askRedo = async () => {
    const list = dropped.map(([k]) => {
      const [path, i] = k.split("::");
      return `change ${Number(i) + 1} in ${path}`;
    });
    try {
      await onAskRedo(`Redo the fix for ${fix.finding_id} without these changes: ${list.join(", ")}. Keep the rest, and run the tests again.`);
      toast.show({ title: "Asked the thread to redo the fix", description: "A new attempt shows here when it is ready." });
    } catch {
      /* the thread view shows why */
    }
  };
  const doOpen = async () => {
    if (!cand) return;
    try {
      const res = await openPr.mutateAsync({ id: fix.id, candidateNo: cand.no });
      if (res.pr) toast.show({ tone: "success", title: `Opened pull request #${res.pr.number}`, action: { label: "View", onClick: () => window.open(res.pr!.url, "_blank", "noopener") } });
      else if (res.approval_id) toast.show({ title: "Asked for approval to open the pull request", description: "It opens when someone approves. Approvals not decided in time are denied." });
      else toast.show({ title: "Opening the pull request" });
    } catch (e) {
      const d = describeError(e);
      toast.show({ tone: "error", title: "Could not open the pull request", description: d.detail ?? d.title });
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-col gap-1.5">
        <div className="flex flex-wrap items-center gap-2 text-label">
          {fix.pr ? (
            <Badge tone="success">
              <GitPullRequest aria-hidden className="size-3" /> {`Pull request #${fix.pr.number} ${fix.pr.state}`}
            </Badge>
          ) : (
            <Badge tone="outline">{fixStatusWords[fix.status]}</Badge>
          )}
          <span className="font-mono text-text-2">{fix.finding_id}</span>
        </div>
        <h3 className="text-body font-semibold text-text">{fix.finding_title ?? `Fix for ${fix.finding_id}`}</h3>
        <p className="flex flex-wrap items-center gap-2 text-label text-text-2">
          {fix.pr?.branch ? (
            <span className="inline-flex items-center gap-1 font-mono">
              <GitBranch aria-hidden className="size-3" />
              {fix.pr.branch}
            </span>
          ) : null}
          <span>{plural(files.length, "file")} changed</span>
          <span className="font-mono text-success">{`+${adds}`}</span>
          <span className="font-mono text-critical">{`−${dels}`}</span>
        </p>
      </div>
      {cand?.summary ? (
        <div>
          <h4 className="mb-1 text-label font-semibold text-text">Kestiro's analysis</h4>
          <p className="text-body-sm text-text-2">{cand.summary}</p>
        </div>
      ) : null}
      <div>
        <h4 className="mb-1 text-label font-semibold text-text">Test results</h4>
        {tests.data ? (
          <div className="flex flex-col gap-1">
            <p className="text-body-sm text-text">
              {tests.data.status === "passed" ? <CircleCheck aria-hidden className="mr-1 inline size-3.5 text-success" /> : <CircleX aria-hidden className="mr-1 inline size-3.5 text-critical" />}
              {`${tests.data.passed} passed, ${tests.data.failed} failed, ${tests.data.skipped} skipped`}
              {tests.data.command ? <code className="ml-2 font-mono text-[11px] text-text-3">{tests.data.command}</code> : null}
            </p>
            <ul className="flex flex-col gap-0.5">
              {tests.data.cases
                .filter((c) => c.status !== "passed")
                .slice(0, 8)
                .map((c) => (
                  <li key={c.name} className="font-mono text-[11px] text-text-2">{`${c.status === "failed" ? "Failed" : "Skipped"}: ${c.name}`}</li>
                ))}
            </ul>
          </div>
        ) : (
          <p className="text-body-sm text-text-2">{cand ? (cand.tests.status === "not_run" ? "Tests have not run yet." : `${cand.tests.passed} passed, ${cand.tests.failed} failed`) : "No attempt yet."}</p>
        )}
      </div>
      <div className="flex flex-col gap-3">
        <div className="flex items-center gap-2">
          <h4 className="flex-1 text-label font-semibold text-text">Files changed</h4>
          <span className="text-label text-text-3">{`${decided} of ${total} reviewed`}</span>
        </div>
        {files.map((f) => (
          <section key={f.path} aria-label={f.path} className="flex flex-col gap-2">
            <div className="flex items-center gap-2">
              <FileDiff aria-hidden className="size-3.5 text-text-3" />
              <code className="min-w-0 flex-1 truncate font-mono text-[12px] text-text">{f.path}</code>
              <span className="font-mono text-[11px] text-success">{`+${f.parsed.additions}`}</span>
              <span className="font-mono text-[11px] text-critical">{`−${f.parsed.deletions}`}</span>
            </div>
            {fix.candidates.length > 1 ? <Timeline fix={fix} file={f.path} /> : null}
            {f.parsed.hunks.map((h, i) => (
              <HunkView key={i} h={h} path={f.path} index={i} decision={decisions[hunkKey(f.path, i)]} onDecide={(d) => decide(hunkKey(f.path, i), d, `change ${i + 1} in ${f.path}`)} />
            ))}
          </section>
        ))}
        {diff.isPending && cand ? <p className="text-body-sm text-text-2">Loading the changes…</p> : null}
      </div>
      {dropped.length > 0 ? (
        <Banner tone="info" title={`${plural(dropped.length, "change")} dropped`}>
          A fix is tested as a whole, so dropping part of it needs a new attempt. Ask the thread to redo it without those changes; the tests run again.
          <div className="mt-2">
            <Button size="sm" onClick={() => void askRedo()}>
              Ask the thread to redo the fix
            </Button>
          </div>
        </Banner>
      ) : null}
      {fix.pr ? (
        <a href={fix.pr.url} target="_blank" rel="noopener noreferrer" className={cn("inline-flex items-center gap-1 text-body-sm text-link", focusRing)}>
          {`View pull request #${fix.pr.number}`}
          <ExternalLink aria-hidden className="size-3.5" />
        </a>
      ) : (
        <Button
          variant="primary"
          icon={<GitPullRequest />}
          disabled={!cand || dropped.length > 0 || fix.status !== "ready"}
          title={dropped.length > 0 ? "Redo the fix without the dropped changes first." : fix.status !== "ready" ? "The fix is not ready to review yet." : undefined}
          loading={openPr.isPending}
          onClick={() => setConfirm(true)}
        >
          Open pull request
        </Button>
      )}
      <ConfirmDialog
        open={confirm}
        onOpenChange={setConfirm}
        title="Open a pull request?"
        description={`Kestiro pushes the fix's branch to the project's repository and opens a pull request for ${fix.finding_id}. Nothing is merged. Your Guard policy may ask for an approval first.`}
        confirmLabel="Open pull request"
        onConfirm={doOpen}
      />
    </div>
  );
}

/** The right panel's Changes tab: the thread's fixes, one at a time. */
export function ChangesPanel({ detail, onAskRedo }: { detail: MissionDetail; onAskRedo: (text: string) => Promise<unknown> }) {
  const fixes = useThreadFixes(detail);
  const [chosen, setChosen] = React.useState<string | null>(null);
  const id = chosen && fixes.some((f) => f.id === chosen) ? chosen : fixes[0]?.id;
  if (!fixes.length)
    return (
      <EmptyState
        icon={<FileDiff />}
        title="No changes yet"
        description="When this thread proposes a fix, its branch, the files it changes, the tests and the pull request show here. Nothing is pushed without your click."
      />
    );
  return (
    <div className="flex flex-col gap-3">
      {fixes.length > 1 ? (
        <Select
          aria-label="Change"
          size="sm"
          value={id ?? null}
          onValueChange={(v) => v && setChosen(v)}
          options={fixes.map((f) => ({ value: f.id, label: f.finding_title ?? f.finding_id, description: `${f.finding_id} · ${fixStatusWords[f.status]}` }))}
        />
      ) : null}
      {id ? <FixChanges key={id} fixId={id} onAskRedo={onAskRedo} /> : null}
    </div>
  );
}
