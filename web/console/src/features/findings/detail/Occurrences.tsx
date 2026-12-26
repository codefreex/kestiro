// Where else the same flaw is in the project: other stored findings with the same rule class
// (the weakness when known, otherwise the kind and rule) or linked as variants. The server works
// the list out from what is stored (GET /findings/{id} occurrences); nothing here is estimated.
import { Link } from "react-router";
import { Button, CopyButton, ProofLabel, SeverityShape, cn, useToast } from "@kestiro/ui";
import { Copy } from "lucide-react";
import { describeError, type FindingDetail, type FindingOccurrence } from "../../../api";
import { plural, proofWords, severityWords } from "../../../lib/words";
import { FindingStatusText } from "../parts";
import { useHuntVariants } from "../proof/api";
import { findingCommands, type FindingCommand } from "./commands";

const focusRing = "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus";
const sevTone: Record<FindingOccurrence["severity"], string> = { critical: "text-critical", high: "text-high", medium: "text-medium", low: "text-low", info: "text-text-3" };

/** Severity as its shape plus its word (never colour or shape alone). */
export function SeverityWord({ severity, className }: { severity: FindingOccurrence["severity"]; className?: string }) {
  return (
    <span className={cn("inline-flex shrink-0 items-center gap-1 text-label", className)}>
      <span className={cn("inline-flex", sevTone[severity])}>
        <SeverityShape severity={severity} size={12} />
      </span>
      <span className="text-text-2">{severityWords[severity]}</span>
    </span>
  );
}

export interface OccurrencesProps {
  f: Pick<FindingDetail, "uid" | "id" | "label" | "occurrences" | "occurrences_total">;
  /** Opens another finding in place (the side pane); without it, rows link to the full page. */
  onOpenFinding?: (uid: string) => void;
}

/** The other places with this flaw, and a way to look for more from a confirmed finding. */
export function Occurrences({ f, onOpenFinding }: OccurrencesProps) {
  const hunt = useHuntVariants(f.uid);
  const toast = useToast();
  const confirmed = f.label === "verified";
  const items = f.occurrences ?? [];
  const total = f.occurrences_total ?? items.length;
  const look = () =>
    hunt.mutate(undefined, {
      onSuccess: (r) => toast.show({ tone: "success", title: r.found ? `Found ${plural(r.found, "possible variant")}` : "Found no variants" }),
      onError: (e) => toast.error(describeError(e).title, { description: describeError(e).detail }),
    });
  return (
    <div className="flex flex-col gap-2">
      <p className="text-body-sm text-text-2" aria-live="polite">
        {total === 0
          ? "No other place in this project has this flaw."
          : total > items.length
            ? `${plural(total, "other place")} in this project. Showing the first ${items.length}.`
            : `${plural(total, "other place")} in this project.`}
      </p>
      {items.length > 0 ? (
        <ul className="flex flex-col divide-y divide-border-1 rounded-control border border-border-1" aria-label={`Other places with the same flaw as ${f.id}`}>
          {items.map((o) => (
            <OccurrenceRow key={o.uid} o={o} onOpenFinding={onOpenFinding} />
          ))}
        </ul>
      ) : null}
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant="secondary" icon={<Copy aria-hidden />} onClick={look} disabled={!confirmed || hunt.isPending} loading={hunt.isPending} loadingLabel="Looking…">
          Look for variants
        </Button>
        <span className="text-label text-text-3">{confirmed ? "Searches the code for the same risky call." : "Starts from a confirmed finding. Verify this one first."}</span>
      </div>
    </div>
  );
}

function OccurrenceRow({ o, onOpenFinding }: { o: FindingOccurrence; onOpenFinding?: (uid: string) => void }) {
  const where = `${o.location.file}:${o.location.start_line}`;
  const label = `${o.id}, ${severityWords[o.severity]}, at ${where}`;
  const body = (
    <>
      <span className="flex min-w-0 items-center gap-2">
        <span className="shrink-0 font-mono text-[12px] text-text">{o.id}</span>
        <SeverityWord severity={o.severity} />
        <span className="min-w-0 truncate font-mono text-[12px] text-text-2" title={where}>
          {where}
        </span>
      </span>
      <span className="flex shrink-0 items-center gap-2">
        <FindingStatusText status={o.status} />
        <ProofLabel proof={o.label} title={proofWords[o.label].description}>
          {proofWords[o.label].label}
        </ProofLabel>
      </span>
    </>
  );
  const cls = cn("flex w-full min-w-0 cursor-pointer flex-wrap items-center justify-between gap-x-3 gap-y-1 px-3 py-2 text-left hover:bg-hover", focusRing);
  return (
    <li>
      {onOpenFinding ? (
        <button type="button" className={cls} aria-label={label} onClick={() => onOpenFinding(o.uid)}>
          {body}
        </button>
      ) : (
        <Link to={`/findings/${encodeURIComponent(o.uid)}`} className={cls} aria-label={label}>
          {body}
        </Link>
      )}
    </li>
  );
}

/** Copyable terminal commands for this finding: the next step for its state, then how to show it. */
export function TerminalCommands({ f, projectPath }: { f: Pick<FindingDetail, "id" | "status" | "label">; projectPath?: string }) {
  const cmds: FindingCommand[] = findingCommands(f);
  if (cmds.length === 0) return null;
  return (
    <div className="flex flex-col gap-1.5">
      <ul className="flex flex-col gap-1.5" aria-label="Terminal commands">
        {cmds.map((c) => (
          <li key={c.command} className="flex min-w-0 items-center gap-2 rounded-control border border-border-1 bg-[var(--ws-surface-2)] py-1 pr-1 pl-3">
            <span className="w-[88px] shrink-0 text-label text-text-3">{c.label}</span>
            {/* A command is never cut: it wraps anywhere, like the design system's command blocks. */}
            <code className="min-w-0 flex-1 py-1 font-mono text-[12px] break-words whitespace-pre-wrap text-text [overflow-wrap:anywhere]">
              {c.command}
            </code>
            <CopyButton text={c.command} label={`Copy the command to ${c.label.toLowerCase()}`} />
          </li>
        ))}
      </ul>
      <p className="text-label text-text-3 [overflow-wrap:anywhere]">{projectPath ? `Run it in ${projectPath}.` : "Run it in the project folder."}</p>
    </div>
  );
}
