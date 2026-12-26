import * as React from "react";
import { Link } from "react-router";
import { CopyButton, ErrorState, IconButton, LoadingState, cn } from "@kestiro/ui";
import { ArrowUpRight, ChevronDown, ChevronUp, X } from "lucide-react";
import { describeError, isApiError, useFinding } from "../../../api";
import { FindingStatusText } from "../parts";
import { findingTitle } from "../../../lib/findingTitle";
import { FindingBody } from "../detail/FindingBody";

// The pieces below moved to ../detail/sections (shared with the full page); kept here for imports.
export { EvidenceItem, impactWords } from "../detail/sections";

const focusRing = "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus";

export interface FindingPaneProps {
  uid: string;
  onClose: () => void;
  onPrev?: () => void;
  onNext?: () => void;
  /** "3 of 16", for screen readers and the header. */
  position?: string;
  /** Inside a sheet (narrow screens): the sheet has its own close button. */
  inSheet?: boolean;
  /** Opens another finding in this pane (from "Same flaw elsewhere"); without it, those link to the full page. */
  onOpenFinding?: (uid: string) => void;
}

/** The split detail pane of the triage view. The content is FindingBody, shared with the full page. */
export function FindingPane({ uid, onClose, onPrev, onNext, position, inSheet, onOpenFinding }: FindingPaneProps) {
  const q = useFinding(uid);
  const headingRef = React.useRef<HTMLHeadingElement>(null);
  return (
    <section aria-label={q.data ? `${q.data.id}, ${q.data.title}` : "Finding"} className="flex h-full min-h-0 flex-col bg-[var(--ws-surface)]" data-testid="finding-pane">
      <header className="flex h-11 shrink-0 items-center gap-1 border-b border-border-1 pr-1.5 pl-3">
        {q.data ? <FindingStatusText status={q.data.status} /> : null}
        <span className="ml-1 font-mono text-label text-text-2">{q.data?.id ?? ""}</span>
        {position ? <span className="ml-1 text-label text-text-3">{position}</span> : null}
        <span className="sr-only" aria-live="polite">
          {q.data ? `Showing ${q.data.id}, ${findingTitle(q.data.title, q.data.rule_id)}${position ? `, ${position}` : ""}` : ""}
        </span>
        <span className="flex-1" />
        <IconButton label="Previous finding" icon={<ChevronUp />} size="sm" variant="ghost" shortcut="k" disabled={!onPrev} onClick={onPrev} />
        <IconButton label="Next finding" icon={<ChevronDown />} size="sm" variant="ghost" shortcut="j" disabled={!onNext} onClick={onNext} />
        {q.data ? (
          <>
            <CopyButton text={`${window.location.origin}/findings/${encodeURIComponent(q.data.uid)}`} label="Copy link to this finding" />
            <Link
              to={`/findings/${encodeURIComponent(q.data.uid)}`}
              aria-label="Open full page"
              title="Open full page"
              className={cn("grid size-7 place-items-center rounded-control text-text-2 hover:bg-hover hover:text-text", focusRing)}
            >
              <ArrowUpRight aria-hidden className="size-4" />
            </Link>
          </>
        ) : null}
        {inSheet ? null : <IconButton label="Close the finding" icon={<X />} size="sm" variant="ghost" shortcut="escape" onClick={onClose} />}
      </header>
      <div className="min-h-0 flex-1 overflow-y-auto">
        {q.isPending ? (
          <LoadingState loading label="Loading the finding" variant="skeleton" />
        ) : q.isError ? (
          <div className="p-4">
            <ErrorState
              title={isApiError(q.error) && q.error.kind === "not_found" ? "This finding is gone" : "Could not load the finding"}
              description={describeError(q.error).detail}
              onRetry={() => void q.refetch()}
            />
          </div>
        ) : (
          <FindingBody key={q.data.uid} f={q.data} layout="pane" headingRef={headingRef} onOpenFinding={onOpenFinding} />
        )}
      </div>
    </section>
  );
}
