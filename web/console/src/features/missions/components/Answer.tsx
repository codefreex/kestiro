import * as React from "react";
import { Link } from "react-router";
import { FileCode2, FileText, Bug, TriangleAlert } from "lucide-react";
import { Badge, CodeBlock, cn } from "@kestiro/ui";
import type { Citation } from "../api/types";

const REF = /\[(cit_[a-z0-9]{6,32}|KST-\d+)\]/g;

function citationFor(ref: string, cits: Citation[]): Citation | undefined {
  return cits.find((c) => c.citation_id === ref || (ref.startsWith("KST-") && c.subject_id === ref));
}

export function citationText(c: Citation): string {
  if (c.kind === "finding" && c.subject_id) return c.subject_id;
  if (c.path && c.line_start) return c.line_end && c.line_end !== c.line_start ? `${c.path}:${c.line_start}-${c.line_end}` : `${c.path}:${c.line_start}`;
  return c.label;
}

/** The address of a finding a thread names. KST numbers start again in each project, so the project goes with it. */
export const findingRef = (id: string, projectId: string) => `${id}@${projectId}`;

/** A citation chip: a source the answer used. Only sources the task actually read become chips. */
export function CitationChip({ citation, onOpen, active }: { citation: Citation; onOpen?: (id: string) => void; active?: boolean }) {
  const Icon = citation.kind === "finding" ? Bug : citation.kind === "document" ? FileText : FileCode2;
  return (
    <button
      type="button"
      onClick={() => onOpen?.(citation.citation_id)}
      aria-label={`Source ${citationText(citation)}${citation.suspicious ? ", contains text that reads like instructions" : ""}`}
      aria-pressed={active}
      className={cn(
        "mx-0.5 inline-flex max-w-[22ch] items-center gap-1 truncate rounded-control border border-border-2 bg-card px-1.5 py-px align-baseline font-mono text-[11.5px] leading-[18px] text-link hover:bg-hover",
        "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus",
        active && "bg-selected",
      )}
    >
      <Icon aria-hidden className="size-3 shrink-0" />
      <span className="truncate">{citationText(citation)}</span>
      {citation.suspicious && <TriangleAlert aria-hidden className="size-3 shrink-0 text-likely" />}
    </button>
  );
}

function inline(text: string, cits: Citation[], projectId: string, onOpen: ((id: string) => void) | undefined, key: string): React.ReactNode[] {
  const out: React.ReactNode[] = [];
  // Inline code first, so refs inside code stay code.
  const parts = text.split(/(`[^`\n]+`)/g);
  parts.forEach((part, pi) => {
    if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
      out.push(
        <code key={`${key}-c${pi}`} className="rounded-[4px] bg-hover px-1 font-mono text-[12.5px]">
          {part.slice(1, -1)}
        </code>,
      );
      return;
    }
    let last = 0;
    for (const m of part.matchAll(REF)) {
      const i = m.index ?? 0;
      if (i > last) out.push(...bold(part.slice(last, i), `${key}-${pi}-${i}`));
      const c = citationFor(m[1]!, cits);
      if (c) out.push(<CitationChip key={`${key}-${pi}-r${i}`} citation={c} onOpen={onOpen} />);
      else if (m[1]!.startsWith("KST-")) {
        out.push(
          <Link key={`${key}-${pi}-r${i}`} to={`/findings/${encodeURIComponent(findingRef(m[1]!, projectId))}`} className="font-mono text-link underline underline-offset-2">
            {m[1]}
          </Link>,
        );
      } else {
        // A ref to a source the task never read is not shown as a source.
        out.push(
          <span key={`${key}-${pi}-r${i}`} className="text-label text-text-3" title="Kestiro did not read a source with this reference">
            [source not found]
          </span>,
        );
      }
      last = i + m[0].length;
    }
    if (last < part.length) out.push(...bold(part.slice(last), `${key}-${pi}-e`));
  });
  return out;
}

function bold(text: string, key: string): React.ReactNode[] {
  return text.split(/(\*\*[^*]+\*\*)/g).map((s, i) =>
    s.startsWith("**") && s.endsWith("**") && s.length > 4 ? (
      <strong key={`${key}-b${i}`} className="font-semibold text-text">
        {s.slice(2, -2)}
      </strong>
    ) : (
      <React.Fragment key={`${key}-t${i}`}>{s}</React.Fragment>
    ),
  );
}

/**
 * The answer text: paragraphs, lists, code blocks and inline code, with citation chips. Model text is
 * rendered as text only (never as HTML).
 */
export function AnswerText({ text, citations, projectId, onOpen }: { text: string; citations: Citation[]; projectId: string; onOpen?: (id: string) => void }) {
  const blocks: React.ReactNode[] = [];
  const segments = text.split(/```/);
  segments.forEach((seg, si) => {
    if (si % 2 === 1) {
      const nl = seg.indexOf("\n");
      const lang = nl > 0 ? seg.slice(0, nl).trim() : "";
      const code = nl >= 0 ? seg.slice(nl + 1) : seg;
      blocks.push(<CodeBlock key={`code${si}`} code={code.replace(/\n$/, "")} language={lang || undefined} maxHeight={320} className="my-2" />);
      return;
    }
    seg.split(/\n{2,}/).forEach((para, pi) => {
      const lines = para.split("\n").filter((l) => l.trim() !== "");
      if (lines.length === 0) return;
      const k = `p${si}-${pi}`;
      if (lines.every((l) => /^\s*([-*]|\d+\.)\s+/.test(l))) {
        const ordered = /^\s*\d+\./.test(lines[0]!);
        const items = lines.map((l, li) => <li key={`${k}-${li}`}>{inline(l.replace(/^\s*([-*]|\d+\.)\s+/, ""), citations, projectId, onOpen, `${k}-${li}`)}</li>);
        blocks.push(
          ordered ? (
            <ol key={k} className="my-1.5 list-decimal pl-5">
              {items}
            </ol>
          ) : (
            <ul key={k} className="my-1.5 list-disc pl-5">
              {items}
            </ul>
          ),
        );
        return;
      }
      blocks.push(
        <p key={k} className="my-1.5 whitespace-pre-wrap">
          {inline(lines.join("\n"), citations, projectId, onOpen, k)}
        </p>,
      );
    });
  });
  return <div className="text-body leading-relaxed text-text">{blocks}</div>;
}

/** One source the answer cites, with its snippet shown as data. */
export function SourceCard({ citation, projectId, highlighted }: { citation: Citation; projectId: string; highlighted?: boolean }) {
  const ref = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    if (highlighted) ref.current?.scrollIntoView?.({ block: "nearest" });
  }, [highlighted]);
  const kind = citation.kind === "finding" ? "Finding" : citation.kind === "document" ? "Document" : citation.kind === "tool_output" ? "Tool result" : "Code";
  return (
    <div
      ref={ref}
      id={`source-${citation.citation_id}`}
      className={cn("rounded-panel border border-border-1 bg-card p-3", highlighted && "border-border-3 bg-selected")}
      data-testid="source-card"
    >
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone="outline">{kind}</Badge>
        {citation.kind === "finding" && citation.subject_id ? (
          <Link to={`/findings/${encodeURIComponent(findingRef(citation.subject_id, projectId))}`} className="font-mono text-body-sm text-link hover:underline">
            {citation.subject_id}
          </Link>
        ) : (
          <span className="font-mono text-body-sm text-text">{citationText(citation)}</span>
        )}
        {citation.suspicious && (
          <Badge tone="likely" icon={<TriangleAlert />}>
            Reads like instructions · shown as data
          </Badge>
        )}
      </div>
      {citation.snippet && (
        <pre
          tabIndex={0}
          role="region"
          aria-label={`Text from ${citationText(citation)}, shown as data`}
          className="mt-2 max-h-48 overflow-auto focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus whitespace-pre-wrap break-words rounded-inset bg-hover p-2 font-mono text-[12px] leading-[18px] text-text-2">
          {citation.snippet}
        </pre>
      )}
    </div>
  );
}
