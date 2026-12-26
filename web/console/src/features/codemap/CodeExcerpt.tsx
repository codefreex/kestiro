import { cn } from "@kestiro/ui";

export interface CodeExcerptProps {
  file: string;
  /** Line number of the first line of `text`. */
  startLine: number;
  text: string;
  /** The line to highlight. */
  highlight?: number;
  className?: string;
}

/**
 * Secrets arrive already hidden as "[REDACTED:aws_key]"; they read "…[hidden]", the same way the
 * finding's location and evidence show them. Exported for tests.
 */
export function hideMarkers(text: string): string {
  return text.replace(/\[REDACTED(?::[a-z0-9_-]+)?\]/gi, "…[hidden]");
}

/** A few lines of a file with real line numbers and one highlighted line. */
export function CodeExcerpt({ file, startLine, text, highlight, className }: CodeExcerptProps) {
  const lines = hideMarkers(text).replace(/\n$/, "").split("\n");
  return (
    <figure className={cn("overflow-hidden rounded-menu border border-border-1 bg-panel", className)}>
      <figcaption className="border-b border-border-1 px-3 py-1.5 font-mono text-[12px] text-text-2">
        {file}
        {highlight ? `:${highlight}` : ""}
      </figcaption>
      <pre className="overflow-x-auto py-1.5 font-mono text-code" tabIndex={0} aria-label={`Lines ${startLine} to ${startLine + lines.length - 1} of ${file}`}>
        {lines.map((l, i) => {
          const n = startLine + i;
          const hot = n === highlight;
          return (
            <div key={n} className={cn("flex min-w-max pr-3", hot ? "bg-selected text-text" : "text-text-2")} data-line={n} data-highlight={hot || undefined}>
              <span aria-hidden className={cn("w-12 shrink-0 select-none pr-3 text-right tabular-nums", hot ? "text-link" : "text-text-3")}>
                {n}
              </span>
              <code className="whitespace-pre">
                {l || " "}
                {hot ? <span className="sr-only"> (this line)</span> : null}
              </code>
            </div>
          );
        })}
      </pre>
    </figure>
  );
}
