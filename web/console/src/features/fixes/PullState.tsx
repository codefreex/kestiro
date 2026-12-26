import { Link } from "react-router";
import { Badge, Banner, Button } from "@kestiro/ui";
import { CircleAlert, CircleCheck, CircleDashed, CircleMinus, ExternalLink, RefreshCw } from "lucide-react";
import type { Fix, PullChecks, PullRequest } from "../../api";
import { absoluteTime, relativeTime } from "../../lib/format";
import { Facts, Section } from "../findings/parts";
import { capital } from "./fixWords";

export function PullLink({ pr, className }: { pr: PullRequest; className?: string }) {
  return (
    <a href={pr.url} target="_blank" rel="noreferrer noopener" className={className ?? "inline-flex items-center gap-1 text-link"}>
      {`${capital(pr.request_name ?? "pull request")} #${pr.number}`}
      <ExternalLink aria-hidden className="size-3.5" />
      <span className="sr-only">(opens in a new tab)</span>
    </a>
  );
}

const checkWords: Record<PullChecks["state"], string> = { passed: "Passed", failed: "Failed", running: "Still running", none: "None reported" };

function CheckIcon({ state }: { state: PullChecks["state"] }) {
  if (state === "passed") return <CircleCheck aria-hidden className="size-4 shrink-0 text-success" />;
  if (state === "failed") return <CircleAlert aria-hidden className="size-4 shrink-0 text-critical" />;
  if (state === "running") return <CircleDashed aria-hidden className="size-4 shrink-0 text-medium" />;
  return <CircleMinus aria-hidden className="size-4 shrink-0 text-text-2" />;
}

function prState(pr: PullRequest): string {
  if (pr.state === "merged") return "Merged";
  if (pr.state === "closed") return "Closed without merging";
  return pr.draft ? "Open as a draft" : "Open for review";
}

/** The pull request on the code host: where it is, its checks, and whether it can be merged. */
export function PullState({ fix, onRefresh, refreshing }: { fix: Fix; onRefresh?: () => void; refreshing?: boolean }) {
  const pr = fix.pr;
  if (!pr) return null;
  return (
    <Section
      title={capital(pr.request_name ?? "pull request")}
      id="fix-pull"
      actions={
        onRefresh ? (
          <Button size="sm" icon={<RefreshCw />} loading={refreshing} loadingLabel="Reading…" onClick={onRefresh}>
            Read it again
          </Button>
        ) : undefined
      }
    >
      <Facts
        items={[
          ["Link", <PullLink pr={pr} />],
          ["State", prState(pr)],
          pr.repo ? ["Repository", `${pr.repo}${pr.host_name ? ` on ${pr.host_name}` : ""}`] : null,
          pr.branch ? ["Branch", <span className="font-mono text-[12px]">{pr.base ? `${pr.branch} into ${pr.base}` : pr.branch}</span>] : null,
          pr.blocked && pr.state === "open" ? ["Cannot be merged", capital(pr.blocked)] : null,
          pr.checked_at ? ["Last read", <time dateTime={pr.checked_at} title={absoluteTime(pr.checked_at)}>{relativeTime(pr.checked_at)}</time>] : null,
        ]}
      />
      {pr.checks ? (
        <div>
          <h3 className="flex items-center gap-2 text-label font-semibold text-text">
            <CheckIcon state={pr.checks.state} />
            {`Your project's checks: ${checkWords[pr.checks.state].toLowerCase()}`}
          </h3>
          {pr.checks.items.length ? (
            <ul className="mt-1 flex flex-col gap-1 pl-6 text-body-sm">
              {pr.checks.items.map((c, i) => (
                <li key={i} className="flex min-w-0 items-center gap-2">
                  <CheckIcon state={c.state} />
                  {c.url && /^https?:\/\//.test(c.url) ? (
                    <a href={c.url} target="_blank" rel="noreferrer noopener" className="min-w-0 break-words text-link">
                      {c.name}
                      <span className="sr-only"> (opens in a new tab)</span>
                    </a>
                  ) : (
                    <span className="min-w-0 break-words text-text">{c.name}</span>
                  )}
                  <span className="text-text-2">{checkWords[c.state]}</span>
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}
      {fix.merge ? <MergeState fix={fix} /> : null}
    </Section>
  );
}

function MergeState({ fix }: { fix: Fix }) {
  const m = fix.merge!;
  const rows = m.conditions ?? [];
  const open = rows.filter((c) => !c.ok);
  return (
    <div className="flex flex-col gap-1 border-t border-border-1 pt-3">
      <h3 className="text-label font-semibold text-text">Automatic merging</h3>
      <p className="break-words text-body-sm text-text">{m.text}</p>
      {m.state === "approval" && fix.approval_id ? (
        <Link to={`/approvals/${encodeURIComponent(fix.approval_id)}`} className="text-body-sm text-link">
          Open the approval
        </Link>
      ) : null}
      {rows.length && m.state !== "off" ? (
        <details open={open.length > 0 && open.length < 4}>
          <summary className="cursor-pointer text-body-sm text-link">{open.length ? `${rows.length - open.length} of ${rows.length} rules are met` : `All ${rows.length} rules are met`}</summary>
          <ul className="mt-2 flex flex-col gap-1 text-body-sm">
            {[...open, ...rows.filter((c) => c.ok)].map((c) => (
              <li key={c.key} className="flex gap-2">
                <CheckIcon state={c.ok ? "passed" : c.wait ? "running" : "failed"} />
                <span className="min-w-0 break-words text-text">
                  {c.text}
                  <span className="sr-only">{c.ok ? ": met" : c.wait ? ": not yet" : ": not met"}</span>
                  {c.detail ? <span className="text-text-2">{` (${c.detail})`}</span> : null}
                </span>
              </li>
            ))}
          </ul>
        </details>
      ) : null}
    </div>
  );
}

const undoTitle: Record<string, string> = { branch_deleted: "This fix was thrown away", pull_closed: "This fix was taken back", revert_pull: "This fix is being taken back" };

export function UndoState({ fix }: { fix: Fix }) {
  const u = fix.undo;
  if (!u) return null;
  const waits = u.pr?.state === "open";
  return (
    <Banner tone={waits ? "warn" : "info"} title={u.pr?.state === "merged" ? "This fix was taken back" : undoTitle[u.kind] ?? "This fix was taken back"} className="mb-4" action={u.pr ? <PullLink pr={u.pr} className="inline-flex items-center gap-1 text-label font-semibold text-link" /> : undefined}>
      {`${u.text}. ${u.by}, ${absoluteTime(u.at)}.`}
    </Banner>
  );
}

const productionTone = { fixed: "success", still_there: "critical", could_not_check: "medium" } as const;
const productionWords = { fixed: "The flaw is gone", still_there: "The flaw is still there", could_not_check: "Could not be checked" } as const;

/** What the proof says about the system that is really running (after a deploy). */
export function ProductionBadge({ p }: { p: NonNullable<Fix["production"]> }) {
  return <Badge tone={productionTone[p.state]}>{p.text || productionWords[p.state]}</Badge>;
}

export function AfterDeploy({ fix, onCheck }: { fix: Fix; onCheck: () => void }) {
  const p = fix.production;
  return (
    <Section
      title="After the deploy"
      id="fix-production"
      description="Kestiro runs the check that showed the flaw again, on what you deployed."
      actions={
        <Button size="sm" onClick={onCheck}>
          Check a deploy
        </Button>
      }
    >
      {p ? (
        <Facts items={[["Result", <ProductionBadge p={p} />], p.environment ? ["Environment", capital(p.environment)] : null, ["Checked", <time dateTime={p.at} title={absoluteTime(p.at)}>{relativeTime(p.at)}</time>]]} />
      ) : (
        <p className="text-body-sm text-text-2">Not checked yet. A merged fix counts as fixed in production only after this check.</p>
      )}
    </Section>
  );
}
