import * as React from "react";
import { Check, Copy } from "lucide-react";
import { cn } from "../../lib/cn";
import { HighlightedLine } from "./highlight";
import { highlightWithShiki } from "./shiki";

/** Copy text to the clipboard; resolves false when the browser refuses. */
export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fall through */
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand?.("copy") ?? false;
    ta.remove();
    return ok;
  } catch {
    return false;
  }
}

export interface CopyButtonProps {
  text: string;
  /** Screen-reader label. Default "Copy". */
  label?: string;
  className?: string;
  onCopied?: () => void;
}

/** Icon button that copies `text` and confirms with a check for 2 seconds. */
export function CopyButton({ text, label = "Copy", className, onCopied }: CopyButtonProps) {
  const [state, setState] = React.useState<"idle" | "copied" | "failed">("idle");
  React.useEffect(() => {
    if (state === "idle") return;
    const t = window.setTimeout(() => setState("idle"), 2000);
    return () => window.clearTimeout(t);
  }, [state]);
  return (
    <button
      type="button"
      aria-label={state === "copied" ? "Copied" : state === "failed" ? "Copy did not work. Select the text instead." : label}
      onClick={async () => {
        const ok = await copyText(text);
        setState(ok ? "copied" : "failed");
        if (ok) onCopied?.();
      }}
      className={cn(
        "inline-flex size-control-sm shrink-0 cursor-pointer items-center justify-center rounded-control text-text-2 hover:bg-hover hover:text-text focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus",
        className,
      )}
    >
      {state === "copied" ? <Check aria-hidden className="size-3.5 text-success" /> : <Copy aria-hidden className="size-3.5" />}
      <span aria-live="polite" className="sr-only">
        {state === "copied" ? "Copied" : ""}
      </span>
    </button>
  );
}

export interface CodeBlockProps extends Omit<React.HTMLAttributes<HTMLDivElement>, "children"> {
  code: string;
  /** Shown in the header ("shell", "yaml"). Also sets data-language. */
  language?: string;
  /** Header text instead of the language: a file path or "Or from the terminal". */
  label?: string;
  /** Line numbers in text-3, not selectable. */
  lineNumbers?: boolean;
  /** Wrap long lines instead of scrolling. */
  wrap?: boolean;
  /** Single-line command style: no header, copy button inside. Long commands wrap, never cut. */
  compact?: boolean;
  /** Hide the copy button. */
  noCopy?: boolean;
  /** Max height before scrolling, px. */
  maxHeight?: number;
}

/** Code, commands and logs in JetBrains Mono, with a copy button. */
export function CodeBlock({ code, language, label, lineNumbers, wrap, compact, noCopy, maxHeight = 420, className, ...rest }: CodeBlockProps) {
  const lines = code.replace(/\n$/, "").split("\n");
  const [shiki, setShiki] = React.useState<{ content: string; color?: string }[][] | null>(null);
  React.useEffect(() => {
    let live = true;
    setShiki(null);
    void highlightWithShiki(code, language).then((tokens) => {
      if (live) setShiki(tokens);
    });
    return () => {
      live = false;
    };
  }, [code, language]);
  if (compact) {
    return (
      <div
        data-language={language}
        className={cn("flex items-start gap-2 rounded-menu border border-border-1 bg-panel py-1 pr-1 pl-3 text-left", className)}
        {...rest}
      >
        {label ? <span className="sr-only">{label}: </span> : null}
        {/* A command is never cut: it wraps (anywhere, since commands have long unbroken words). */}
        <code className="min-w-0 flex-1 py-[5px] font-mono text-code break-words whitespace-pre-wrap text-text [overflow-wrap:anywhere]">
          {language === "shell" ? <span aria-hidden className="mr-2 text-text-2 select-none">$</span> : null}
          {code}
        </code>
        {noCopy ? null : <CopyButton text={code} label={`Copy: ${code}`} />}
      </div>
    );
  }
  return (
    <div data-language={language} className={cn("overflow-hidden rounded-menu border border-border-1 bg-panel", className)} {...rest}>
      {label || language || !noCopy ? (
        <div className="flex h-9 items-center gap-2 border-b border-border-1 bg-card pr-1 pl-3">
          <span className="min-w-0 flex-1 truncate font-mono text-[12px] text-text-2">{label ?? language ?? ""}</span>
          {noCopy ? null : <CopyButton text={code} label={label ? `Copy ${label}` : "Copy code"} />}
        </div>
      ) : null}
      <pre
        tabIndex={0}
        aria-label={label ?? (language ? `${language} code` : "Code")}
        className={cn("overflow-auto py-2 font-mono text-code text-text", wrap ? "whitespace-pre-wrap break-words" : "whitespace-pre")}
        style={{ maxHeight }}
      >
        <code className="block">
          {lines.map((line, i) => (
            <span key={i} className="flex px-3">
              {lineNumbers ? (
                <span aria-hidden className="mr-4 inline-block w-8 shrink-0 text-right text-text-3 select-none">
                  {i + 1}
                </span>
              ) : null}
              <span className="min-w-0">
                <HighlightedLine line={line} language={language} tokens={shiki?.[i]} />
              </span>
            </span>
          ))}
        </code>
      </pre>
    </div>
  );
}
