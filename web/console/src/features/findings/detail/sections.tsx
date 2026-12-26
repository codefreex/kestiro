// Read-only pieces of the finding detail, shared by the side pane and the full page (FindingBody).
import * as React from "react";
import { Banner, Button, CopyButton, EmptyState, ErrorState, cn, useToast } from "@kestiro/ui";
import { ChevronRight, CircleAlert, CircleCheck, CircleSlash, FileSignature, FlaskConical, RefreshCw } from "lucide-react";
import { describeError, useVerifyEvidence, type EvidenceVerification, type FindingDetail, type FindingEvent, type Proof } from "../../../api";
import { absoluteTime } from "../../../lib/format";
import { findingStatusWords, proofWords } from "../../../lib/words";
import { Facts } from "../parts";

const focusRing = "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus";

/** Reachability and exposure in plain words, from the context Kestiro measured (never guessed). */
export function impactWords(f: Pick<FindingDetail, "context">): string {
  const c = f.context;
  if (!c) return "";
  const parts = [c.reachable ? "Reachable from an entry point" : "No route from an entry point found yet", c.internet_exposed ? "exposed to the internet" : "", c.handles_money_or_personal_data ? "handles money or personal data" : ""].filter(Boolean);
  return parts.join(", ");
}

function lines(s: string | undefined): number {
  return s ? s.split("\n").length : 0;
}

/** One evidence block: a header with its line count and copy, the text in mono when open. */
export function EvidenceItem({ title, text, defaultOpen }: { title: string; text: string; defaultOpen?: boolean }) {
  const [open, setOpen] = React.useState(!!defaultOpen);
  const id = React.useId();
  const n = lines(text);
  return (
    <div className="border-b border-border-1 last:border-b-0">
      <div className="flex items-center gap-1 pr-1">
        <button
          type="button"
          aria-expanded={open}
          aria-controls={id}
          onClick={() => setOpen(!open)}
          className={cn("flex h-9 min-w-0 flex-1 cursor-pointer items-center gap-2 px-3 text-left text-body-sm", focusRing)}
        >
          <ChevronRight aria-hidden className={cn("size-3.5 shrink-0 text-text-3 transition-transform duration-120", open && "rotate-90")} />
          <span className="font-medium text-text">{title}</span>
          <span className="text-label text-text-3">{n === 1 ? "1 line" : `${n} lines`}</span>
        </button>
        <CopyButton text={text} label={`Copy ${title.toLowerCase()}`} />
      </div>
      {open ? (
        <pre id={id} className="max-h-72 overflow-auto px-3 pb-3 font-mono text-[12px] leading-[18px] whitespace-pre-wrap break-words text-text-2">
          {text}
        </pre>
      ) : null}
    </div>
  );
}

/** What a reproduction recorded, as accordions with copy: a test and what it printed, or requests and responses. */
export function EvidenceAccordions({ proof }: { proof: Proof | null | undefined }) {
  if (proof?.kind === "test") {
    const items = (proof.steps ?? []).flatMap((s, i) => [
      { title: i === 0 ? "The test" : `What run ${i + 1} used`, text: s.request },
      { title: i === 0 ? "What it printed" : `What run ${i + 1} printed`, text: s.output ?? s.response },
    ]);
    const shown = items.filter((x): x is { title: string; text: string } => !!x.text);
    if (shown.length === 0) return <p className="text-body-sm text-text-2">The test and what it printed are in the signed evidence file.</p>;
    return (
      <div className="overflow-hidden rounded-control border border-border-1 bg-[var(--ws-surface-2)]">
        {shown.map((x) => (
          <EvidenceItem key={x.title} title={x.title} text={x.text} />
        ))}
      </div>
    );
  }
  const requests = (proof?.steps ?? []).map((s) => s.request).filter(Boolean).join("\n\n");
  const responses = (proof?.steps ?? []).map((s) => s.response ?? s.output).filter(Boolean).join("\n\n");
  if (!requests && !responses) {
    return <p className="text-body-sm text-text-2">No evidence yet. A reproduction records the request and the response it got.</p>;
  }
  return (
    <div className="overflow-hidden rounded-control border border-border-1 bg-[var(--ws-surface-2)]">
      {requests ? <EvidenceItem title="Request" text={requests} /> : null}
      {responses ? <EvidenceItem title="Response" text={responses} defaultOpen={!requests} /> : null}
    </div>
  );
}

const proofResultWords: Record<Proof["result"], string> = {
  reproduced: "Reproduced safely",
  not_reproduced: "Not reproduced",
  inconclusive: "Inconclusive",
};
const proofKindWords: Record<Proof["kind"], string> = { test: "Test", exploit: "Exploit", request: "Request", trace: "Trace" };
const afterFixWords = {
  blocked: "After the fix the same proof fails: the attack is blocked.",
  still_reproduces: "After the fix the proof still reproduces.",
  inconclusive: "After the fix the replay was inconclusive.",
} as const;

/** The reproduction result and its steps, or a way to start one. The step texts are in Evidence. */
export function ProofView({ proof, label, onVerify, busy }: { proof: Proof | null | undefined; label: FindingDetail["label"]; onVerify: () => void; busy: boolean }) {
  if (!proof) {
    return (
      <EmptyState
        framed={false}
        level={3}
        icon={<FlaskConical />}
        title={label === "verified" ? "The proof is not available" : "Not reproduced yet"}
        description="Verify runs the attack safely, away from your system. If it reproduces, the finding becomes Confirmed and the proof is signed."
        action={
          <Button onClick={onVerify} loading={busy} loadingLabel="Reproducing…">
            Verify
          </Button>
        }
      />
    );
  }
  const icon =
    proof.result === "reproduced" ? (
      <CircleAlert aria-hidden className="size-4 text-critical" />
    ) : proof.result === "not_reproduced" ? (
      <CircleCheck aria-hidden className="size-4 text-success" />
    ) : (
      <CircleSlash aria-hidden className="size-4 text-text-2" />
    );
  return (
    <div className="flex flex-col gap-3">
      <p className="inline-flex flex-wrap items-center gap-2 text-body font-medium text-text">
        {icon}
        {proofResultWords[proof.result]}
        <span className="font-normal text-text-2">
          {` · ${proofKindWords[proof.kind]} · `}
          <time dateTime={proof.ran_at}>{absoluteTime(proof.ran_at)}</time>
        </span>
      </p>
      {proof.summary ? <p className="text-body-sm text-text">{proof.summary}</p> : null}
      {proof.steps?.length ? (
        <ol className="flex list-decimal flex-col gap-1 pl-5 text-body-sm text-text-2" aria-label="How it was reproduced">
          {proof.steps.map((s, i) => (
            <li key={i}>{s.title}</li>
          ))}
        </ol>
      ) : null}
      {proof.after_fix?.result ? <Banner tone={proof.after_fix.result === "blocked" ? "success" : "warn"}>{afterFixWords[proof.after_fix.result]}</Banner> : null}
    </div>
  );
}

const evidenceWords: Record<EvidenceVerification["result"], { title: string; tone: "success" | "danger" | "warn" }> = {
  valid: { title: "Signature checks out", tone: "success" },
  invalid: { title: "Signature does not match", tone: "danger" },
  inconclusive: { title: "Could not check the signature", tone: "warn" },
};

/** The check of the signed evidence file, with a way to check it again. */
export function EvidenceView({ evidence, evidenceRef }: { evidence: EvidenceVerification | null | undefined; evidenceRef?: string }) {
  const recheck = useVerifyEvidence();
  const toast = useToast();
  const shown = recheck.data ?? evidence;
  if (!evidenceRef && !shown) {
    return <p className="text-body-sm text-text-2">No signed evidence file yet. Kestiro signs one when it reproduces the finding.</p>;
  }
  return (
    <div className="flex flex-col gap-3">
      {shown ? (
        <>
          <Banner tone={evidenceWords[shown.result].tone} icon={<FileSignature />} title={evidenceWords[shown.result].title}>
            {shown.reasons.length > 0 ? shown.reasons.join(" ") : undefined}
          </Banner>
          <Facts
            items={[
              shown.signed_at ? ["Signed", absoluteTime(shown.signed_at)] : null,
              shown.key_id ? ["Key", <span className="font-mono text-[12px] break-all">{shown.key_id}</span>] : null,
              shown.tool ? ["Made by", `${shown.tool}${shown.tool_version ? ` ${shown.tool_version}` : ""}`] : null,
              shown.commit ? ["Commit", <span className="font-mono text-[12px]">{shown.commit.slice(0, 12)}</span>] : null,
              ["Checked", absoluteTime(shown.checked_at)],
            ]}
          />
          {shown.subjects && shown.subjects.length > 0 ? (
            <ul className="flex flex-col gap-1 text-body-sm" aria-label="Files in the evidence">
              {shown.subjects.map((s) => (
                <li key={s.name} className="flex items-center gap-2">
                  {s.ok ? <CircleCheck aria-hidden className="size-3.5 text-success" /> : <CircleAlert aria-hidden className="size-3.5 text-critical" />}
                  <span className="truncate font-mono text-[12px]">{s.name}</span>
                  <span className="sr-only">{s.ok ? "matches" : "does not match"}</span>
                </li>
              ))}
            </ul>
          ) : null}
        </>
      ) : (
        <p className="text-body-sm text-text-2">The evidence file has not been checked yet.</p>
      )}
      {recheck.isError ? <ErrorState inline title="Could not check the evidence" description={describeError(recheck.error).detail} /> : null}
      {evidenceRef ? (
        <Button
          size="sm"
          icon={<RefreshCw />}
          loading={recheck.isPending}
          loadingLabel="Checking…"
          className="self-start"
          onClick={() =>
            recheck.mutate(
              { ref: evidenceRef },
              {
                onSuccess: (r) =>
                  toast.show({ tone: r.result === "valid" ? "success" : "error", title: r.result === "valid" ? "Checked the signature: it matches" : "Checked the signature: it does not match" }),
              },
            )
          }
        >
          Check the signature again
        </Button>
      ) : null}
    </div>
  );
}

function word(v: string | undefined): string | undefined {
  if (!v) return undefined;
  return (findingStatusWords as Record<string, string>)[v] ?? (proofWords as Record<string, { label: string }>)[v]?.label ?? v;
}

/** One history entry in plain words. */
export function eventText(e: FindingEvent): string {
  const to = word(e.to);
  const from = word(e.from);
  switch (e.kind) {
    case "created":
      return "Found by a scan";
    case "imported":
      return "Imported";
    case "label":
      return `Proof changed${from ? ` from ${from}` : ""} to ${to ?? "unknown"}`;
    case "assignee":
      if (!e.to) return e.from ? `Given to nobody (was ${e.from})` : "Given to nobody";
      return e.from ? `Assigned to ${e.to} (was ${e.from})` : `Assigned to ${e.to}`;
    case "impact":
      return e.to === "cleared" ? "Business impact cleared" : "Business impact edited";
    default:
      return `Status changed${from ? ` from ${from}` : ""} to ${to ?? "unknown"}`;
  }
}

/** "kestiro" (the scanner's own name in records) reads as the product name. Exported for tests. */
export function actorName(actor: string): string {
  return actor === "kestiro" ? "Kestiro scan" : actor;
}

/** A reason that only says who found it ("found by kestiro") repeats the line above it. */
function repeatsSource(e: FindingEvent): boolean {
  return e.kind === "created" && /^found by \S+$/i.test(e.reason ?? "");
}

export function History({ events }: { events: FindingEvent[] }) {
  if (events.length === 0) return <p className="text-body-sm text-text-2">No changes recorded yet.</p>;
  const sorted = [...events].sort((a, b) => b.at.localeCompare(a.at));
  return (
    <ol className="flex flex-col gap-3" aria-label="History">
      {sorted.map((e) => (
        <li key={e.id} className="flex flex-col gap-0.5 border-l-2 border-border-2 pl-3">
          <p className="text-body-sm text-text">
            <span className="font-medium">{eventText(e)}</span>
            <span className="text-text-2">{` · ${actorName(e.actor)}`}</span>
          </p>
          {e.reason && !repeatsSource(e) ? <p className="text-body-sm text-text-2">{`Reason: ${e.reason}`}</p> : null}
          {e.approver ? <p className="text-body-sm text-text-2">{`Approved by ${e.approver}${e.expires_at ? `, until ${absoluteTime(e.expires_at)}` : ""}`}</p> : null}
          <time dateTime={e.at} className="text-label text-text-3">
            {absoluteTime(e.at)}
          </time>
        </li>
      ))}
    </ol>
  );
}
