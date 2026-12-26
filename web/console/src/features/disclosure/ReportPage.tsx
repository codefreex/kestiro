import * as React from "react";
import { useLocation, useParams } from "react-router";
import { Badge, Banner, Button, CodeBlock, DiffViewer, Field, Input, PageHeader, Select, SeverityBadge, Textarea } from "@kestiro/ui";
import { CircleCheck, CircleX, Pencil, Send } from "lucide-react";
import type { Severity } from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { absoluteTime } from "../../lib/format";
import { severityWords } from "../../lib/words";
import { Facts, Pill, Section } from "../findings/parts";
import { splitDiff } from "../fixes/fixWords";
import { ProofPlayerView } from "../livetests/ProofPlayer";
import { BackLink, ReasonDialog } from "../protect/parts";
import { AfterSending } from "./AfterSending";
import {
  useDisclosureLog,
  useDisclosureProof,
  useDisclosureReport,
  useEditReport,
  useRelease,
  useReportAction,
  type DisclosureReport,
  type DisclosureReportEdit,
  type DisclosureView,
} from "./api";
import { FormDialog, LinkText, OutLink, useRun, whereOf } from "./parts";
import { channelWords, logText, outcomeWords, platformNames, reportStateWords } from "./words";

/** One report on one screen: what was checked, the proof, the text, the fix, and one button. */
export function ReportPage() {
  const { id = "" } = useParams();
  const q = useDisclosureReport(id);
  usePageTitle(q.data ? q.data.report.draft.title : "Report");
  const from = (useLocation().state as { from?: string } | null)?.from ?? "/disclosure/review";
  return (
    <div className="flex w-full max-w-[860px] flex-col gap-5">
      <BackLink to={from}>{from.endsWith("tracker") ? "Tracker" : from.endsWith("publishing") ? "Publishing" : from.endsWith("review") ? "All reports" : "Back"}</BackLink>
      <QueryState query={q} what="this report" loadingLabel="Loading the report" errorTitle="Could not load this report">
        {(v) => <ReportView view={v} />}
      </QueryState>
    </div>
  );
}

export function ReportView({ view: v }: { view: DisclosureView }) {
  const r = v.report;
  const [editing, setEditing] = React.useState(false);
  const state = reportStateWords[r.state];
  const waiting = r.state === "review" || r.state === "ready";
  const out = !!r.sent && !waiting && r.state !== "dropped";
  return (
    <>
      <PageHeader
        title={<span className="[overflow-wrap:anywhere]">{r.draft.title}</span>}
        description={`${whereOf(r)} · ${v.program.name} on ${platformNames[r.platform]}`}
        meta={
          <>
            <SeverityBadge severity={r.severity} />
            <Pill status={state.pill}>{r.outcome ? (outcomeWords[r.outcome]?.label ?? r.outcome) : state.label}</Pill>
          </>
        }
      />
      {r.send_note && r.state !== "closed" ? <Banner tone={r.state === "handed" ? "info" : "warn"} title={r.send_note} /> : null}
      {r.state === "dropped" ? (
        <Banner tone="info" title="You put this report away">
          {r.drop_reason}
        </Banner>
      ) : null}
      {out ? <AfterSending view={v} /> : null}

      {out ? null : <Checks view={v} />}
      <Section id="proof" title="Proof" description={r.kind === "live" ? "What was sent and what came back, from the signed record." : "The test that showed the flaw, from the signed record."}>
        <Proof id={r.id} />
      </Section>
      <Outgoing view={v} onEdit={waiting ? () => setEditing(true) : undefined} />
      <Known report={r} open={waiting} />
      <Fix report={r} />
      <History id={r.id} />
      {out ? null : <Actions view={v} onEdit={() => setEditing(true)} />}
      {editing ? <EditDialog report={r} onClose={() => setEditing(false)} /> : null}
    </>
  );
}

function Checks({ view: v }: { view: DisclosureView }) {
  const failed = v.checks.filter((c) => !c.ok && !c.late).length;
  const text = failed ? `${failed} of ${v.checks.length} not passed yet` : v.checks.every((c) => c.ok) ? "Everything needed before sending is in order." : "Everything is in order. What is left is yours.";
  return (
    <Section id="checks" title="Checks" description={text}>
      <ul className="flex flex-col">
        {v.checks.map((c) => (
          <li key={c.id} className="flex gap-3 border-b border-border-1 py-2.5 last:border-b-0">
            {c.ok ? <CircleCheck aria-hidden className="mt-0.5 size-4 shrink-0 text-success" /> : <CircleX aria-hidden className="mt-0.5 size-4 shrink-0 text-medium" />}
            <div className="min-w-0">
              <p className="text-body-sm font-medium text-text">
                {c.title}
                <span className="sr-only">{c.ok ? ": passed" : ": not passed"}</span>
              </p>
              <p className="text-body-sm break-words text-text-2">{c.detail}</p>
            </div>
          </li>
        ))}
      </ul>
    </Section>
  );
}

function Proof({ id }: { id: string }) {
  const q = useDisclosureProof(id);
  return (
    <QueryState query={q} what="this proof" loadingLabel="Loading the proof" errorTitle="Could not load this proof">
      {(p) => <ProofPlayerView proof={p} />}
    </QueryState>
  );
}

/** Exactly what goes out, to whom, through what. */
function Outgoing({ view: v, onEdit }: { view: DisclosureView; onEdit?: () => void }) {
  const o = v.outgoing;
  const fields = Object.entries(o.fields ?? {});
  return (
    <Section
      id="text"
      title={v.report.sent ? "What was sent" : "What goes out"}
      description={`${channelWords[o.channel]}. To ${o.to}.`}
      actions={
        onEdit ? (
          <Button size="sm" icon={<Pencil />} onClick={onEdit}>
            Edit
          </Button>
        ) : undefined
      }
    >
      <Facts
        items={[
          ["Title", o.title],
          ["CVSS", <span key="c" className="font-mono text-code break-all">{v.report.cvss}</span>],
          ["Weakness", v.report.cwe],
          ["Programme rule", v.report.scope_entry],
        ]}
      />
      {o.channel === "form" && fields.length ? (
        <div className="flex flex-col gap-3">
          {fields.map(([k, val]) => (
            <CodeBlock key={k} label={k} code={val} wrap maxHeight={360} />
          ))}
        </div>
      ) : (
        <>
          <CodeBlock label="Text" code={o.body} wrap maxHeight={520} />
          {/* HackerOne takes the impact as a field of its own. */}
          {v.report.platform === "hackerone" ? <CodeBlock label="Impact" code={v.report.draft.impact} wrap maxHeight={360} /> : null}
        </>
      )}
      {v.report.draft.model_used ? <p className="text-label font-normal text-text-2">Worded with {v.report.draft.model_used}. The facts come from the signed record.</p> : null}
    </Section>
  );
}

/** What looks like this flaw already. */
function Known({ report: r, open }: { report: DisclosureReport; open: boolean }) {
  const run = useRun();
  const act = useReportAction();
  const [ask, setAsk] = React.useState(false);
  const d = r.duplicate;
  return (
    <Section
      id="known"
      title="Reported before?"
      description={`Looked in ${d.checked.join(", ") || "nothing yet"}, ${absoluteTime(d.checked_at)}.`}
      actions={
        open ? (
          <Button
            size="sm"
            variant="ghost"
            loading={act.isPending && act.variables?.action === "duplicate-check"}
            loadingLabel="Looking…"
            onClick={() => void run(() => act.mutateAsync({ id: r.id, action: "duplicate-check" }), "Looked again")}
          >
            Look again
          </Button>
        ) : undefined
      }
    >
      {d.matches.length === 0 ? (
        <p className="text-body-sm text-text-2">Nothing similar found.</p>
      ) : (
        <ul className="flex flex-col gap-2">
          {d.matches.map((m) => (
            <li key={m.source + m.ref} className="flex flex-col gap-1 rounded-control border border-border-1 p-3">
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone={m.score >= 0.8 ? "critical" : m.score >= 0.5 ? "medium" : "neutral"}>{Math.round(m.score * 100)} of 100 alike</Badge>
                <span className="text-body-sm font-medium break-words text-text">
                  {m.ref.startsWith("rpt_") ? <LinkText to={`/disclosure/reports/${encodeURIComponent(m.ref)}`}>{m.title}</LinkText> : <OutLink href={m.url}>{m.title}</OutLink>}
                </span>
              </div>
              <p className="text-body-sm text-text-2">{m.why}</p>
            </li>
          ))}
        </ul>
      )}
      {d.not_checked?.length ? <p className="text-body-sm text-text-2">Could not look in {d.not_checked.join(", ")}.</p> : null}
      {d.override ? (
        <p className="text-body-sm text-text-2">
          {d.override.by} says it is new: “{d.override.reason}”
        </p>
      ) : open && d.score >= 0.5 ? (
        <Button className="self-start" size="sm" onClick={() => setAsk(true)}>
          It is a different flaw
        </Button>
      ) : null}
      <ReasonDialog
        open={ask}
        onOpenChange={setAsk}
        title="Why is this a different flaw?"
        hint="Kept with the report."
        confirmLabel="Save"
        confirmingLabel="Saving…"
        onConfirm={(reason) => act.mutateAsync({ id: r.id, action: "not-duplicate", body: { reason } })}
      />
    </Section>
  );
}

function Fix({ report: r }: { report: DisclosureReport }) {
  const p = r.patch;
  const tested = p?.failed_before && p.passed_after;
  return (
    <Section
      id="fix"
      title="Fix we send along"
      description={p ? (tested ? `The test ${p.test_path} fails without this change and passes with it.` : "The test did not pass yet, so this fix is not sent.") : undefined}
    >
      {p ? (
        <div className="flex flex-col gap-3">
          {splitDiff(p.diff).map((d, i) => (
            <DiffViewer key={i} diff={d} hideLayoutToggle />
          ))}
        </div>
      ) : (
        <p className="text-body-sm text-text-2">
          {r.patch_note ?? "There is no change to send for this report."}
          {r.repo && !r.sent ? " Research the project again to try once more. A fix that passes its test is added to this report." : null}
        </p>
      )}
    </Section>
  );
}

function History({ id }: { id: string }) {
  const q = useDisclosureLog(id);
  const entries = q.data?.entries ?? [];
  if (!entries.length) return null;
  return (
    <Section id="history" title="History">
      <ul className="flex flex-col gap-1.5">
        {entries.map((e) => (
          <li key={e.seq} className="flex flex-wrap gap-x-2 text-body-sm">
            <span className="text-text">{logText(e.kind)}</span>
            <span className="text-text-2">
              {e.actor} · {absoluteTime(e.at)}
            </span>
            {typeof e.detail?.why === "string" ? <span className="basis-full break-words text-text-2">{e.detail.why}</span> : null}
          </li>
        ))}
      </ul>
    </Section>
  );
}

const sendLabel: Record<DisclosureReport["channel"], string> = { api: "Send to", advisory: "Send to", email: "Send mail to", form: "Prepare for" };

/** The one decision on this page, always in reach of a thumb. */
function Actions({ view: v, onEdit }: { view: DisclosureView; onEdit: () => void }) {
  const r = v.report;
  const run = useRun();
  const act = useReportAction();
  const release = useRelease();
  const [drop, setDrop] = React.useState(false);
  const doing = (a: string) => act.isPending && act.variables?.action === a;
  const blocked = v.checks.find((c) => !c.ok && !c.late);
  const line =
    r.state === "dropped"
      ? "Put away. Nothing is sent."
      : r.state === "ready"
        ? (v.send_problem ?? "You read it. Sending asks for your fingerprint, face or PIN.")
        : v.ready
          ? "Read the report, then say so. Sending is a step of its own."
          : (blocked?.detail ?? "Not every check has passed yet.");
  return (
    <div
      className="sticky bottom-0 z-10 -mx-4 flex flex-col gap-2 border-t border-border-1 bg-[var(--ws-surface)] px-4 py-3 sm:mx-0 sm:rounded-card sm:border"
      data-testid="report-actions"
    >
      <p className="text-body-sm text-text-2" role="status">
        {line}
      </p>
      <div className="flex flex-wrap items-center gap-2">
        {r.state === "dropped" ? (
          <Button variant="primary" size="lg" loading={doing("restore")} onClick={() => void run(() => act.mutateAsync({ id: r.id, action: "restore" }), "Took the report back")}>
            Take it back
          </Button>
        ) : r.state === "ready" ? (
          <Button
            variant="primary"
            size="lg"
            className="max-sm:flex-1"
            icon={<Send />}
            disabled={!v.can_send}
            loading={release.isPending}
            loadingLabel="Waiting for your confirmation…"
            onClick={() => void run(() => release.mutateAsync({ id: r.id, what: "submit" }), r.channel === "form" ? "Prepared the report" : "Sent the report")}
          >
            {sendLabel[r.channel]} {r.channel === "email" ? v.outgoing.to : platformNames[r.platform]}
          </Button>
        ) : (
          <Button
            variant="primary"
            size="lg"
            className="max-sm:flex-1"
            disabled={!v.ready}
            loading={doing("read")}
            loadingLabel="Saving…"
            onClick={() => void run(() => act.mutateAsync({ id: r.id, action: "read", body: { digest: v.digest } }), "Marked as read")}
          >
            I have read it
          </Button>
        )}
        {r.state === "dropped" ? null : (
          <>
            <Button size="lg" onClick={onEdit}>
              Edit
            </Button>
            <Button size="lg" variant="ghost" onClick={() => setDrop(true)}>
              Put away
            </Button>
          </>
        )}
      </div>
      <ReasonDialog
        open={drop}
        onOpenChange={setDrop}
        title="Put this report away?"
        description="Nothing is sent. You can take it back later."
        hint="Kept with the report."
        confirmLabel="Put away"
        confirmingLabel="Putting away…"
        onConfirm={(reason) => act.mutateAsync({ id: r.id, action: "drop", body: { reason } })}
      />
    </div>
  );
}

const severities: Severity[] = ["critical", "high", "medium", "low", "info"];

function EditDialog({ report: r, onClose }: { report: DisclosureReport; onClose: () => void }) {
  const edit = useEditReport();
  const [was] = React.useState<Record<"title" | "summary" | "impact" | "steps" | "fix" | "severity" | "cvss" | "channel", string>>({
    title: r.draft.title,
    summary: r.draft.summary,
    impact: r.draft.impact,
    steps: r.draft.steps,
    fix: r.draft.fix,
    severity: r.severity,
    cvss: r.cvss,
    channel: r.channel,
  });
  const [f, setF] = React.useState(was);
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF((x) => ({ ...x, [k]: e.target.value }));
  const change = Object.fromEntries(Object.entries(f).filter(([k, v]) => v !== was[k as keyof typeof f])) as DisclosureReportEdit;
  return (
    <FormDialog
      open
      onOpenChange={(o) => !o && onClose()}
      size="lg"
      title="Edit the report"
      description="The proof and the fix come from the signed record and stay as they are. After a change the report needs to be read again."
      confirmLabel="Save changes"
      confirmingLabel="Saving…"
      disabled={Object.keys(change).length === 0 || !f.title.trim()}
      onConfirm={() => edit.mutateAsync({ id: r.id, edit: change })}
    >
      <Field label="Title">
        <Input value={f.title} onChange={set("title")} />
      </Field>
      <Field label="Summary">
        <Textarea value={f.summary} onChange={set("summary")} autoGrow maxRows={12} />
      </Field>
      <Field label="Impact" description="What somebody could do with it, and what they need first.">
        <Textarea value={f.impact} onChange={set("impact")} autoGrow maxRows={12} />
      </Field>
      <Field label="Steps to reproduce">
        <Textarea value={f.steps} onChange={set("steps")} autoGrow maxRows={14} />
      </Field>
      <Field label="Suggested fix">
        <Textarea value={f.fix} onChange={set("fix")} autoGrow maxRows={12} />
      </Field>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Severity">
          <Select options={severities.map((s) => ({ value: s as string, label: severityWords[s] }))} value={f.severity} onValueChange={(s) => s && setF((x) => ({ ...x, severity: s }))} />
        </Field>
        <Field label="CVSS">
          <Input mono value={f.cvss} onChange={set("cvss")} />
        </Field>
      </div>
      {r.platform === "github" ? (
        <Field label="How to send it">
          <Select
            options={[
              { value: "advisory", label: "As a private report on GitHub" },
              { value: "email", label: "By mail to the security contact" },
            ]}
            value={f.channel}
            onValueChange={(s) => s && setF((x) => ({ ...x, channel: s }))}
          />
        </Field>
      ) : null}
    </FormDialog>
  );
}
