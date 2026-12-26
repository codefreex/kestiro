// One finding's detail, shared by the side pane of the findings list and the full page, so the
// two never drift: the same blocks in the same words, laid out as one column with a pinned action
// bar (pane) or as a page header with two columns of cards (page).
import * as React from "react";
import { Link, useNavigate } from "react-router";
import { Badge, Banner, Button, Card, CardHeader, CodeBlock, PageHeader, SeverityBadge, Textarea, cn, useToast, type Crumb } from "@kestiro/ui";
import { CircleSlash, FlaskConical, MessagesSquare, RotateCcw, ShieldCheck, Wrench } from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import {
  describeError,
  qk,
  useJob,
  useProject,
  useStartFix,
  useUpdateFinding,
  useVerifyFinding,
  type FindingDetail,
  type UpdateFindingRequest,
} from "../../../api";
import { useMissions } from "../../missions/api/hooks";
import { useInvestigateFinding } from "../../missions/investigate";
import { FileLocator, FindingFlowPanel } from "../../codemap";
import { absoluteTime, relativeTime } from "../../../lib/format";
import { findingKindWords, fixStatusWords, proofWords } from "../../../lib/words";
import { findingTitle } from "../../../lib/findingTitle";
import { Facts, FindingStatusText, ProgressBar, ProofBadge } from "../parts";
import { AcceptRiskDialog, NotReproducedDialog } from "../StatusDialogs";
import { ProofTimeline } from "../proof/ProofTimeline";
import { EvidenceAccordions, EvidenceView, History, ProofView, actorName, impactWords } from "./sections";
import { AssigneeField, BusinessImpact } from "./triageFields";
import { Occurrences, SeverityWord, TerminalCommands } from "./Occurrences";
import { HuntAll } from "../depth/HuntAll";
import { KeyReachBlock } from "../depth/KeyReach";
import { ScoreBlock } from "../depth/Score";
import { AccountFinding, accountProof, accountReach, isAccountFinding } from "../../posture/AccountFinding";

export type FindingLayout = "pane" | "page";

export interface FindingBodyProps {
  f: FindingDetail;
  layout: FindingLayout;
  /** Page only: breadcrumbs for the header. */
  crumbs?: Crumb[];
  /** Pane only: focus target when the finding changes. */
  headingRef?: React.RefObject<HTMLHeadingElement | null>;
  /** Opens another finding in place (the side pane of the list). */
  onOpenFinding?: (uid: string) => void;
}

/** Labels shared by the pane, the page and the list's bulk bar (Kestiro Cloud uses the same words). */
export const ACCEPT_RISK_LABEL = "Accept risk…";
export const NOT_REPRODUCED_LABEL = "Mark as not reproduced…";

/** The actions on one finding, with their toasts; both layouts call the same code. */
function useFindingActions(f: FindingDetail, layout: FindingLayout) {
  const navigate = useNavigate();
  const toast = useToast();
  const qc = useQueryClient();
  const update = useUpdateFinding();
  const verify = useVerifyFinding();
  const startFix = useStartFix();
  const { investigate, pending: investigating } = useInvestigateFinding();
  const [jobId, setJobId] = React.useState<string | undefined>();
  const job = useJob(jobId);

  // When the reproduction job ends, refresh the finding and say how it went.
  const jobStatus = job.data?.status;
  React.useEffect(() => {
    if (!jobId || !jobStatus || jobStatus === "queued" || jobStatus === "running") return;
    void qc.invalidateQueries({ queryKey: qk.findings.detail(f.uid) });
    void qc.invalidateQueries({ queryKey: qk.findings.all() });
    if (jobStatus === "done") toast.show({ tone: "success", title: `Finished checking ${f.id}`, description: "The proof and label are up to date." });
    else toast.show({ tone: "error", title: `Could not reproduce ${f.id}`, description: job.data?.error?.detail ?? job.data?.error?.title ?? "The reproduction did not finish." });
    setJobId(undefined);
  }, [jobId, jobStatus, qc, f.uid, f.id, toast, job.data?.error]);

  const change = async (body: UpdateFindingRequest, title: string) => {
    const prev = f.status;
    await update.mutateAsync({ id: f.uid, ...body });
    const canUndo = prev === "open" && body.status !== "open";
    toast.show({
      tone: "success",
      title,
      undo: canUndo ? () => update.mutateAsync({ id: f.uid, status: "open", reason: "Undo" }).then(() => undefined) : undefined,
      undoneTitle: `Reopened ${f.id}`,
    });
  };

  const onVerify = async () => {
    try {
      const j = await verify.mutateAsync(f.uid);
      setJobId(j.id);
      toast.show({ title: `Started reproducing ${f.id} safely, away from your system`, description: "This updates when it finishes." });
    } catch (e) {
      const d = describeError(e);
      toast.show({ tone: "error", title: "Could not start the check", description: d.detail ?? d.title });
    }
  };

  const onFix = async () => {
    try {
      const fix = await startFix.mutateAsync({ id: f.uid });
      const to = `/fixes/${encodeURIComponent(fix.id)}`;
      if (layout === "page") {
        toast.show({ tone: "success", title: `Started a fix for ${f.id}` });
        navigate(to);
      } else {
        toast.show({ tone: "success", title: `Started a fix for ${f.id}`, action: { label: "Open", onClick: () => navigate(to) } });
      }
    } catch (e) {
      const d = describeError(e);
      toast.show({ tone: "error", title: "Could not start a fix", description: d.detail ?? d.title });
    }
  };

  const onReopen = () =>
    change({ status: "open", reason: "Reopened from the console" }, `Reopened ${f.id}`).catch((e) =>
      toast.show({ tone: "error", title: "Could not reopen", description: describeError(e).detail }),
    );

  const running = !!jobId && (!jobStatus || jobStatus === "queued" || jobStatus === "running");
  return {
    change,
    onVerify,
    onFix,
    onReopen,
    investigate: () => investigate(f),
    investigating,
    verifying: verify.isPending || running,
    running,
    progress: job.data?.progress_pct,
    fixing: startFix.isPending,
    updating: update.isPending,
  };
}

/** A titled block: a card with an h2 on the page, a plain block with an h3 in the pane. */
function Block({ layout, title, id, children, className }: { layout: FindingLayout; title: string; id: string; children: React.ReactNode; className?: string }) {
  if (layout === "page") {
    return (
      <Card as="section" padding="md" className={cn("flex min-w-0 flex-col gap-3", className)} aria-labelledby={id}>
        <CardHeader title={<span id={id}>{title}</span>} level={2} />
        {children}
      </Card>
    );
  }
  return (
    <section className={cn("flex min-w-0 flex-col gap-2", className)} aria-labelledby={id}>
      <h3 id={id} className="text-body-sm font-semibold text-text">
        {title}
      </h3>
      {children}
    </section>
  );
}

export function FindingBody({ f, layout, crumbs, headingRef, onOpenFinding }: FindingBodyProps) {
  const a = useFindingActions(f, layout);
  const navigate = useNavigate();
  const onOpenFix = (id: string) => navigate(`/fixes/${encodeURIComponent(id)}`);
  const threads = useMissions();
  const project = useProject(f.project_id);
  const [note, setNote] = React.useState("");
  const [dialog, setDialog] = React.useState<null | "accept" | "not_reproduced">(null);
  const pane = layout === "pane";
  const idp = pane ? "pane-" : "";
  const closed = f.status === "accepted" || f.status === "not_reproduced" || f.status === "fixed";
  const activeFix = f.fixes.find((x) => !["failed", "cancelled", "merged"].includes(x.status));
  const linked = (threads.data?.items ?? []).filter((m) => m.title.includes(f.id));
  const title = findingTitle(f.title, f.rule_id);
  const where = f.location.start_line > 0 ? `${f.location.file}:${f.location.start_line}` : f.location.file;
  // A finding about a connected account has no code to run or to show: it is tried from outside.
  const ofAccount = isAccountFinding(f.rule_id);
  const lineWords = f.location.end_line && f.location.end_line !== f.location.start_line ? `lines ${f.location.start_line} to ${f.location.end_line}` : `line ${f.location.start_line}`;

  /* ---------------------------------------------------------------- the blocks, built once */

  const facts = (
    <Facts
      className={pane ? "grid-cols-[minmax(96px,max-content)_1fr]" : undefined}
      items={[
        ["Status", <FindingStatusText status={f.status} />],
        ["Assigned to", <AssigneeField f={f} />],
        f.owner_why ? ["Why this owner", f.owner_why] : null,
        ["Reachability", ofAccount ? accountReach(f.context) : impactWords(f)],
        ["Location", <span className="font-mono text-[12px] break-all">{where}</span>],
        ["Rule", <span className="font-mono text-[12px] break-all">{f.rule_id}</span>],
        f.cwe ? ["Weakness", <span className="font-mono text-[12px]">{f.cwe}</span>] : null,
        ["Proof", ofAccount ? accountProof[f.label] : proofWords[f.label].description],
        ["Confidence", `${Math.round(f.confidence * 100)} in 100`],
        f.source ? ["Found by", actorName(f.source)] : null,
        ["First seen", <time dateTime={f.first_seen}>{absoluteTime(f.first_seen)}</time>],
        ["Last seen", <time dateTime={f.last_seen}>{absoluteTime(f.last_seen)}</time>],
        f.acceptance ? ["Risk accepted until", `${absoluteTime(f.acceptance.expires_at)}, approved by ${f.acceptance.approver}`] : null,
        f.cvss_vector && !f.cvss ? ["Score vector", <span className="font-mono text-[12px] break-all">{f.cvss_vector}</span>] : null,
        linked.length
          ? [
              "Threads",
              <span className="flex flex-col gap-0.5">
                {linked.map((m) => (
                  <Link key={m.id} to={`/threads/${encodeURIComponent(m.id)}`} className="truncate text-link underline-offset-2 hover:underline">
                    {m.title}
                  </Link>
                ))}
              </span>,
            ]
          : null,
      ]}
    />
  );
  const links = (f.references ?? []).filter((r) => /^https?:\/\//.test(r));
  const references =
    links.length > 0 ? (
      <ul className="flex flex-col gap-1 text-body-sm" aria-label="References">
        {links.map((r) => (
          <li key={r} className="truncate">
            <a href={r} target="_blank" rel="noreferrer noopener" className="text-link">
              {r}
            </a>
          </li>
        ))}
      </ul>
    ) : null;

  const summary = (
    <Block layout={layout} title="Summary" id={`${idp}finding-summary`}>
      <p className="text-body-sm whitespace-pre-wrap break-words text-text">{f.description || "No description was recorded."}</p>
      {f.remediation ? (
        <div>
          {pane ? <h4 className="mb-1 text-label font-semibold text-text">How to fix it</h4> : <h3 className="text-label font-medium text-text-2">How to fix it</h3>}
          <p className="mt-1 text-body-sm whitespace-pre-wrap break-words text-text">{f.remediation}</p>
        </div>
      ) : null}
    </Block>
  );

  const score = f.score_parts?.length ? (
    <Block layout={layout} title="Priority" id={`${idp}finding-score`}>
      <ScoreBlock f={f} />
    </Block>
  ) : null;

  const keyReach =
    f.kind === "secrets" ? (
      <Block layout={layout} title="What this key opens" id={`${idp}finding-key-reach`}>
        <KeyReachBlock f={f} headingLevel={pane ? 4 : 3} />
      </Block>
    ) : null;

  const account = ofAccount ? (
    <Block layout={layout} title="Connected account" id={`${idp}finding-account`}>
      <AccountFinding uid={f.uid} title={title} />
    </Block>
  ) : null;

  const impact = (
    <Block layout={layout} title="Business impact" id={`${idp}finding-impact`}>
      <BusinessImpact f={f} />
    </Block>
  );

  const location = ofAccount ? null : (
    <Block layout={layout} title="Location" id={`${idp}finding-location`}>
      <CodeBlock code={f.location.snippet ?? where} label={`${f.location.file}, ${lineWords}`} maxHeight={pane ? 240 : 320} />
      {!f.location.snippet ? <p className="text-label text-text-2">The scan did not keep the code at this location.</p> : null}
    </Block>
  );

  const flow = ofAccount ? null : pane ? (
    <FindingFlowPanel findingId={f.uid} headingLevel={3} />
  ) : (
    <Card as="section" padding="md" className="flex min-w-0 flex-col gap-3">
      <FindingFlowPanel findingId={f.uid} headingLevel={2} />
      <FileLocator projectId={f.project_id} file={f.location.file} mapHref={`/findings/map?file=${encodeURIComponent(f.location.file)}`} />
    </Card>
  );

  const proof = ofAccount && !f.proof ? null : (
    <Block layout={layout} title="Proof" id={`${idp}finding-proof`}>
      <ProofView proof={f.proof} label={f.label} onVerify={() => void a.onVerify()} busy={a.verifying} />
      <ProofTimeline findingId={f.uid} />
    </Block>
  );

  const evidence = (
    <Block layout={layout} title="Evidence" id={`${idp}finding-evidence-items`}>
      <EvidenceAccordions proof={f.proof} />
    </Block>
  );

  const signature = (
    <Block layout={layout} title="Signature check" id={`${idp}finding-evidence`}>
      <EvidenceView evidence={f.evidence} evidenceRef={f.evidence_ref} />
    </Block>
  );

  const elsewhere = (
    <Block layout={layout} title="Same flaw elsewhere" id={`${idp}finding-occurrences`}>
      <Occurrences f={f} onOpenFinding={onOpenFinding} />
      <HuntAll f={f} />
    </Block>
  );

  const fixes = (
    <Block layout={layout} title="Fixes" id={`${idp}finding-fixes`}>
      {f.fixes.length === 0 ? (
        <p className="text-body-sm text-text-2">No fix yet. Fix writes candidates, runs your tests on each and replays the proof against them.</p>
      ) : (
        <ul className="flex flex-col divide-y divide-border-1">
          {f.fixes.map((x) => (
            <li key={x.id} className="flex items-center justify-between gap-2 py-2 text-body-sm">
              <Link to={`/fixes/${encodeURIComponent(x.id)}`} className="text-link">
                {fixStatusWords[x.status]}
              </Link>
              <span className="text-text-2">
                {x.pr ? `Pull request #${x.pr.number} · ` : ""}
                {relativeTime(x.created_at)}
              </span>
            </li>
          ))}
        </ul>
      )}
    </Block>
  );

  const review = (
    <Block layout={layout} title="Review" id={`${idp}finding-review`}>
      {closed ? (
        <div className="flex flex-wrap items-center gap-2">
          <FindingStatusText status={f.status} />
          {pane ? (
            <Button size="sm" variant="secondary" icon={<RotateCcw />} loading={a.updating} onClick={() => void a.onReopen()}>
              Reopen
            </Button>
          ) : null}
        </div>
      ) : (
        <div className="flex flex-col gap-2">
          <label htmlFor={`note-${idp}${f.uid}`} className="text-label text-text-2">
            Note (optional): kept as the reason when you accept the risk or mark it as not reproduced
          </label>
          <Textarea id={`note-${idp}${f.uid}`} rows={2} value={note} onChange={(e) => setNote(e.target.value)} placeholder="What you checked, or why" />
          {pane ? (
            <div className="flex flex-wrap gap-2">
              {f.label !== "verified" && !ofAccount ? (
                <Button size="sm" variant="ghost" icon={<FlaskConical />} loading={a.verifying} loadingLabel="Reproducing…" onClick={() => void a.onVerify()}>
                  Reproduce safely
                </Button>
              ) : null}
              {activeFix ? (
                <Button size="sm" variant="ghost" icon={<Wrench />} onClick={() => onOpenFix(activeFix.id)}>
                  Open the fix
                </Button>
              ) : f.status === "open" ? (
                <Button size="sm" variant="ghost" icon={<Wrench />} loading={a.fixing} onClick={() => void a.onFix()}>
                  Start a fix
                </Button>
              ) : null}
            </div>
          ) : null}
        </div>
      )}
    </Block>
  );

  const terminal = (
    <Block layout={layout} title="In the terminal" id={`${idp}finding-terminal`}>
      <TerminalCommands f={f} projectPath={project.data?.path} />
    </Block>
  );

  const history = (
    <Block layout={layout} title="History" id={`${idp}finding-history`}>
      <History events={f.history} />
    </Block>
  );

  const banners = (
    <>
      {a.running ? (
        <Banner tone="info" icon={<FlaskConical />} title={`Reproducing ${f.id} safely, away from your system`}>
          <ProgressBar value={a.progress} label="Reproduction progress" className="mt-2 max-w-md" />
        </Banner>
      ) : null}
      {f.status === "accepted" && f.acceptance ? (
        <Banner tone="warn" icon={<ShieldCheck />} title={`Risk accepted until ${absoluteTime(f.acceptance.expires_at)}`}>
          {`Approved by ${f.acceptance.approver}. Reason: ${f.acceptance.reason}. It opens again by itself on that date.`}
        </Banner>
      ) : null}
    </>
  );

  const dialogs = (
    <>
      <AcceptRiskDialog
        open={dialog === "accept"}
        onOpenChange={(o) => !o && setDialog(null)}
        count={1}
        label={f.id}
        initialReason={note}
        onSubmit={(body) => a.change(body, `Accepted the risk of ${f.id}`)}
      />
      <NotReproducedDialog
        open={dialog === "not_reproduced"}
        onOpenChange={(o) => !o && setDialog(null)}
        count={1}
        label={f.id}
        initialReason={note}
        onSubmit={(body) => a.change(body, `Marked ${f.id} not reproduced`)}
      />
    </>
  );

  /* ---------------------------------------------------------------- pane: one column, actions pinned */

  if (pane) {
    return (
      <div className="ws-fade flex flex-col gap-5 px-4 py-4">
        <div className="flex flex-col gap-2">
          <h2 ref={headingRef} tabIndex={-1} className="text-heading font-semibold text-text outline-none">
            {title}
          </h2>
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge tone="outline">
              <SeverityWord severity={f.severity} />
            </Badge>
            <ProofBadge label={f.label} long />
            <Badge tone="outline">{findingKindWords[f.kind]}</Badge>
          </div>
        </div>
        {banners}
        {facts}
        {references}
        <FileLocator projectId={f.project_id} file={f.location.file} mapHref={`/findings/map?file=${encodeURIComponent(f.location.file)}`} />
        {summary}
        {account}
        {keyReach}
        {score}
        {impact}
        {location}
        {flow}
        {proof}
        {evidence}
        {signature}
        {elsewhere}
        {fixes}
        {review}
        {terminal}
        {history}
        {/* The decisions stay in reach while reading: a bar pinned to the bottom of the pane. */}
        <div className="sticky bottom-0 -mx-4 -mb-4 flex flex-wrap items-center gap-2 border-t border-border-1 bg-[var(--ws-surface)] px-4 py-2.5" data-testid="finding-actions">
          {!closed ? (
            <>
              <Button size="sm" variant="secondary" icon={<ShieldCheck />} onClick={() => setDialog("accept")}>
                {ACCEPT_RISK_LABEL}
              </Button>
              <Button size="sm" variant="secondary" icon={<CircleSlash />} onClick={() => setDialog("not_reproduced")}>
                {NOT_REPRODUCED_LABEL}
              </Button>
            </>
          ) : null}
          <Button size="sm" variant="primary" icon={<MessagesSquare />} loading={a.investigating} className="ml-auto" onClick={() => void a.investigate()}>
            Investigate in a thread
          </Button>
        </div>
        {dialogs}
      </div>
    );
  }

  /* ---------------------------------------------------------------- page: header, then two columns */

  return (
    <>
      <PageHeader
        breadcrumbs={crumbs}
        title={title}
        meta={
          <>
            <SeverityBadge severity={f.severity} />
            <ProofBadge label={f.label} long />
            <Badge tone="outline" mono>
              {f.id}
            </Badge>
          </>
        }
        description={
          <span className="inline-flex flex-wrap items-center gap-x-3 gap-y-1">
            <FindingStatusText status={f.status} />
            <span>{findingKindWords[f.kind] ?? f.kind}</span>
            <span>
              First seen <time dateTime={f.first_seen}>{relativeTime(f.first_seen)}</time>
            </span>
          </span>
        }
        actions={
          <>
            {ofAccount ? null : f.label !== "verified" ? (
              <Button variant="primary" icon={<FlaskConical />} loading={a.verifying} loadingLabel="Reproducing…" onClick={() => void a.onVerify()}>
                Verify
              </Button>
            ) : (
              <Button icon={<FlaskConical />} loading={a.verifying} loadingLabel="Reproducing…" onClick={() => void a.onVerify()}>
                Verify again
              </Button>
            )}
            {activeFix ? (
              <Button icon={<Wrench />} onClick={() => onOpenFix(activeFix.id)}>
                Open the fix
              </Button>
            ) : (
              <Button variant={f.label === "verified" ? "primary" : "secondary"} icon={<Wrench />} loading={a.fixing} loadingLabel="Starting…" disabled={closed} onClick={() => void a.onFix()}>
                Fix
              </Button>
            )}
            {closed ? (
              <Button variant="ghost" icon={<RotateCcw />} loading={a.updating} onClick={() => void a.onReopen()}>
                Reopen
              </Button>
            ) : (
              <>
                <Button variant="ghost" icon={<ShieldCheck />} onClick={() => setDialog("accept")}>
                  {ACCEPT_RISK_LABEL}
                </Button>
                <Button variant="ghost" icon={<CircleSlash />} onClick={() => setDialog("not_reproduced")}>
                  {NOT_REPRODUCED_LABEL}
                </Button>
              </>
            )}
            <Button variant="ghost" icon={<MessagesSquare />} loading={a.investigating} onClick={() => void a.investigate()}>
              Investigate in a thread
            </Button>
          </>
        }
      />
      {a.running || (f.status === "accepted" && f.acceptance) ? <div className="mb-4 flex flex-col gap-3">{banners}</div> : null}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="flex min-w-0 flex-col gap-4">
          {summary}
          {account}
          {keyReach}
          {impact}
          {location}
          {flow}
          {proof}
          {evidence}
          {history}
        </div>
        <div className="flex min-w-0 flex-col gap-4">
          <Block layout={layout} title="Details" id="finding-details">
            {facts}
            {references}
          </Block>
          {score}
          {review}
          {terminal}
          {signature}
          {elsewhere}
          {fixes}
        </div>
      </div>
      {dialogs}
    </>
  );
}
