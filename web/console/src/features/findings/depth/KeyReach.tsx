import * as React from "react";
import { Badge, Banner, Button, ConfirmDialog } from "@kestiro/ui";
import { KeyRound, ScanSearch } from "lucide-react";
import { describeError, type FindingDetail } from "../../../api";
import { QueryState } from "../../../components/States";
import { relativeTime } from "../../../lib/format";
import { useAskKeyReach, useKeyReach, type KeyReach, type KeyReachAnswer } from "./api";

const levelWords: Record<string, string> = { read: "Read", write: "Change", admin: "Full control" };

/** What a leaked key opens, asked from the service that issued it, and how to replace the key. */
export function KeyReachBlock({ f, headingLevel = 3 }: { f: FindingDetail; headingLevel?: 3 | 4 }) {
  const q = useKeyReach(f.uid);
  return (
    <QueryState query={q} loadingLabel="Loading what this key opens" errorTitle="Could not load what this key opens" what="this key">
      {(d) => <Loaded f={f} d={d} headingLevel={headingLevel} />}
    </QueryState>
  );
}

function Loaded({ f, d: { answer, guide }, headingLevel }: { f: FindingDetail; d: KeyReach; headingLevel: 3 | 4 }) {
  const ask = useAskKeyReach(f.uid);
  const [confirm, setConfirm] = React.useState(false);
  const Heading = headingLevel === 4 ? "h4" : "h3";
  const failed = ask.error ? describeError(ask.error) : undefined;
  return (
    <>
      {answer ? <Answer a={answer} /> : <p className="text-body-sm text-text-2">Nobody has asked yet what this key opens. Kestiro can ask the service that issued it, with requests that only read.</p>}
      {failed ? (
        <Banner tone="warn" title={failed.title}>
          {failed.detail}
        </Banner>
      ) : null}
      <div>
        <Button size="sm" variant="secondary" icon={<ScanSearch />} loading={ask.isPending} loadingLabel="Asking…" onClick={() => setConfirm(true)}>
          {answer ? "Ask again" : "See what this key opens"}
        </Button>
      </div>
      <div className="flex flex-col gap-1.5">
        <Heading className="text-label font-semibold text-text">Replace this {guide.what}</Heading>
        {guide.automatic === "all" ? (
          <p className="text-body-sm text-text">
            Kestiro can do it for you: <code className="font-mono text-[12px]">kestiro rotate {f.id}</code>
          </p>
        ) : null}
        <ol className="list-decimal space-y-1 pl-5 text-body-sm text-text">
          {guide.steps.map((s) => (
            <li key={s} className="break-words">
              {s}
            </li>
          ))}
        </ol>
        {guide.page ? (
          <a href={guide.page} target="_blank" rel="noreferrer noopener" className="text-body-sm break-all text-link">
            {guide.page}
          </a>
        ) : null}
      </div>
      <ConfirmDialog
        open={confirm}
        onOpenChange={setConfirm}
        tone="primary"
        title="Ask the service what this key opens?"
        description={`Kestiro reads the key from ${f.location.file} and sends it only to the service that issued it. It asks who the key belongs to and what it may do, and changes nothing. The service may record these requests.`}
        confirmLabel="Ask the service"
        onConfirm={() => {
          setConfirm(false);
          ask.mutate();
        }}
      />
    </>
  );
}

function Answer({ a }: { a: KeyReachAnswer }) {
  const access = a.access ?? [];
  const limits = a.limits ?? [];
  const calls = a.calls ?? [];
  return (
    <div className="ws-fade flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-1.5">
        <Badge tone={a.live ? "critical" : "outline"}>{a.live ? "The key works" : "The key no longer works"}</Badge>
        {a.live && a.level ? <Badge tone="outline">{levelWords[a.level] ?? a.level}</Badge> : null}
        <span className="text-label text-text-2">Asked {relativeTime(a.checked_at)}</span>
      </div>
      <p className="text-body-sm break-words text-text">{a.summary}</p>
      {access.length ? (
        <ul className="flex max-h-64 flex-col divide-y divide-border-1 overflow-y-auto rounded-md border border-border-1" aria-label="What the key opens" tabIndex={0}>
          {access.map((x) => (
            <li key={`${x.kind}:${x.name}`} className="flex items-center gap-2 px-3 py-1.5 text-body-sm">
              <KeyRound aria-hidden className="size-3.5 shrink-0 text-text-2" />
              <span className="min-w-0 flex-1 truncate font-mono text-[12px]" title={x.name}>
                {x.name}
              </span>
              <span className="shrink-0 text-label text-text-2">
                {x.kind}
                {x.private ? ", private" : ""}
                {x.level ? `, ${(levelWords[x.level] ?? x.level).toLowerCase()}` : ""}
              </span>
            </li>
          ))}
        </ul>
      ) : null}
      {a.total > access.length ? <p className="text-label text-text-2">{`${a.total - access.length} more are not listed.`}</p> : null}
      {limits.map((l) => (
        <p key={l} className="text-label text-text-2">
          {l}
        </p>
      ))}
      {calls.length ? (
        <details className="text-label text-text-2">
          <summary className="cursor-pointer">{`${calls.length} ${calls.length === 1 ? "request was" : "requests were"} made`}</summary>
          <ul className="mt-1 flex flex-col gap-0.5 font-mono text-[12px]">
            {calls.map((c, i) => (
              <li key={i} className="break-all">
                {c}
              </li>
            ))}
          </ul>
        </details>
      ) : null}
    </div>
  );
}
