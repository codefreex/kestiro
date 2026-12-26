import * as React from "react";
import { Banner, Button, ConfirmDialog, Dialog, Field, Input, Select, Textarea } from "@kestiro/ui";
import { ExternalLink } from "lucide-react";
import { QueryState } from "../../components/States";
import { absoluteTime } from "../../lib/format";
import { dateInputValue, Facts, Section } from "../findings/parts";
import { useDisclosurePreview, useRelease, useReportAction, useUnpublish, type DisclosureView, type Release } from "./api";
import { FormDialog, OutLink, useRun } from "./parts";
import { daysLeft, outcomeWords, platformNames } from "./words";

type Open = "submitted" | "outcome" | "fixed" | "extend" | "preview" | "unpublish" | undefined;

const iso = (day: string) => new Date(`${day}T12:00:00`).toISOString();

/** What happens after a report went out: the answer, the deadline, the CVE number, the fix, the page. */
export function AfterSending({ view: v }: { view: DisclosureView }) {
  const r = v.report;
  const sent = r.sent!;
  const clock = r.clock;
  const run = useRun();
  const act = useReportAction();
  const release = useRelease();
  const unpublish = useUnpublish();
  const [open, setOpen] = React.useState<Open>();
  const close = () => setOpen(undefined);
  const doing = (a: string) => act.isPending && act.variables?.action === a;
  const go = (what: Release, done: string, via_github?: boolean) => void run(() => release.mutateAsync({ id: r.id, what, via_github }), done);
  const sending = (what: Release) => release.isPending && release.variables?.what === what;
  const handed = r.state === "handed";
  const deadline = clock?.extended_to ?? clock?.deadline_at;
  // Only these two can be asked. Every other answer the person writes down.
  const readable = !!sent.reference && (r.platform === "hackerone" || sent.via === "advisory");
  const page = v.outgoing.submit_url && /^https:\/\//.test(v.outgoing.submit_url) ? v.outgoing.submit_url : undefined;

  return (
    <>
      {handed ? (
        <Section
          id="hand"
          title="Submit it yourself"
          description={r.channel === "email" ? "The message is saved. Open it in your mail program and send it." : `${platformNames[r.platform]} takes reports on its own page. Every field is ready to copy below.`}
        >
          {sent.file ? <p className="text-body-sm break-all text-text-2">Saved at {sent.file}</p> : null}
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="primary" size="lg" onClick={() => setOpen("submitted")}>
              I submitted it
            </Button>
            <Button size="lg" variant="ghost" loading={doing("not-submitted")} onClick={() => void run(() => act.mutateAsync({ id: r.id, action: "not-submitted" }), "Took the report back")}>
              I did not submit it
            </Button>
            {page ? (
              <a className="inline-flex min-h-10 items-center gap-1.5 text-body-sm text-link underline-offset-2 hover:underline" href={page} target="_blank" rel="noreferrer noopener">
                Open the programme page <ExternalLink aria-hidden className="size-3.5" />
              </a>
            ) : null}
          </div>
        </Section>
      ) : (
        <Section
          id="answer"
          title="Answer"
          actions={
            readable ? (
              <Button size="sm" variant="ghost" loading={doing("answer")} loadingLabel="Reading…" onClick={() => void run(() => act.mutateAsync({ id: r.id, action: "answer" }), "Read the answer")}>
                Read again
              </Button>
            ) : undefined
          }
        >
          <Facts
            items={[
              ["Sent", `${absoluteTime(sent.at)} by ${sent.by}`],
              ["To", sent.to],
              !!sent.reference && ["Reference", <OutLink key="u" href={sent.url}>{sent.reference}</OutLink>],
              ["Outcome", r.outcome ? (outcomeWords[r.outcome]?.label ?? r.outcome) : "No answer yet"],
              !!r.outcome_note && ["Note", r.outcome_note],
              !!r.remote_state && [`State on ${platformNames[r.platform]}`, r.remote_state],
              !!r.bounty && ["Bounty", r.bounty],
            ]}
          />
          <Button className="self-start" size="sm" onClick={() => setOpen("outcome")}>
            Write down the answer
          </Button>
        </Section>
      )}

      {clock && deadline ? (
        <Section id="clock" title="Deadline" description="The flaw may become public on this day, or as soon as a fix is out.">
          <Facts
            items={[
              ["Public from", `${absoluteTime(deadline)}${r.publication ? "" : `, ${daysLeft(deadline)}`}`],
              !!clock.why && ["Moved because", clock.why],
              ["First reply", clock.replied_at ? absoluteTime(clock.replied_at) : "None yet"],
              ["Fixed", clock.fix_at ? `${absoluteTime(clock.fix_at)}${clock.fix_version ? ` in ${clock.fix_version}` : ""}` : "Not yet"],
            ]}
          />
          <div className="flex flex-wrap gap-2">
            <Button size="sm" onClick={() => setOpen("fixed")}>
              {clock.fix_at ? "Change the fix" : "It is fixed"}
            </Button>
            {clock.fix_at ? null : (
              <Button size="sm" variant="ghost" onClick={() => setOpen("extend")}>
                Give more time
              </Button>
            )}
          </div>
        </Section>
      ) : null}

      {handed ? null : (
        <Section id="cve" title="CVE number and fix">
          <Facts
            items={[
              ["CVE", r.cve?.id ?? (r.cve?.requested_at ? `Asked for on ${absoluteTime(r.cve.requested_at)}` : "None yet")],
              !!r.cve?.file && ["Request form", <span key="f" className="break-all">{r.cve.file}</span>],
              ["Fix", r.offered ? <OutLink href={r.offered.url}>Pull request offered</OutLink> : r.patch ? "Sent as part of the report" : "We have none"],
            ]}
          />
          <div className="flex flex-wrap gap-2">
            {!r.cve?.id && !r.cve?.requested_at ? (
              <>
                {r.channel === "advisory" ? (
                  <Button size="sm" disabled={release.isPending} onClick={() => go("cve", "Asked GitHub for a CVE number", true)}>
                    Ask GitHub for a CVE number
                  </Button>
                ) : null}
                <Button size="sm" variant={r.channel === "advisory" ? "ghost" : "secondary"} disabled={release.isPending} onClick={() => go("cve", "Prepared the CVE request", false)}>
                  Prepare a request for MITRE
                </Button>
              </>
            ) : null}
            {r.patch && !r.offered && r.channel === "advisory" ? (
              <Button size="sm" loading={sending("offer-fix")} loadingLabel="Waiting for your confirmation…" onClick={() => go("offer-fix", "Offered the fix")}>
                Offer the fix as a pull request
              </Button>
            ) : null}
          </div>
        </Section>
      )}

      {clock ? (
        <Section id="page" title="Public page" description={r.publication ? `Published ${absoluteTime(r.publication.at)} by ${r.publication.by}.` : v.publish.why}>
          <div className="flex flex-wrap gap-2">
            {r.publication ? (
              <Button size="sm" variant="ghost" onClick={() => setOpen("unpublish")}>
                Remove the page
              </Button>
            ) : (
              <Button
                size="sm"
                variant={v.publish.allowed ? "primary" : "secondary"}
                disabled={!v.publish.allowed}
                loading={sending("publish")}
                loadingLabel="Waiting for your confirmation…"
                onClick={() => go("publish", "Published the page")}
              >
                Publish the page
              </Button>
            )}
            <Button size="sm" onClick={() => setOpen("preview")}>
              Look at the page
            </Button>
          </div>
        </Section>
      ) : null}

      {open === "submitted" ? <SubmittedDialog id={r.id} close={close} /> : null}
      {open === "outcome" ? <OutcomeDialog view={v} close={close} /> : null}
      {open === "fixed" ? <FixedDialog view={v} close={close} /> : null}
      {open === "extend" ? <ExtendDialog view={v} close={close} /> : null}
      {open === "preview" ? <PreviewDialog id={r.id} close={close} /> : null}
      <ConfirmDialog
        open={open === "unpublish"}
        onOpenChange={(o) => !o && close()}
        title="Remove the public page?"
        description="The file is taken out of the pages folder and the CVE list. Copies on your website stay until you upload the folder again."
        confirmLabel="Remove the page"
        confirmingLabel="Removing…"
        onConfirm={async () => {
          await run(() => unpublish.mutateAsync(r.id), "Removed the page");
        }}
      />
    </>
  );
}

function SubmittedDialog({ id, close }: { id: string; close: () => void }) {
  const act = useReportAction();
  const [reference, setReference] = React.useState("");
  const [url, setUrl] = React.useState("");
  return (
    <FormDialog
      open
      onOpenChange={(o) => !o && close()}
      title="You submitted it"
      description="The deadline starts now. The number helps you find the report again."
      confirmLabel="Save"
      confirmingLabel="Saving…"
      onConfirm={() => act.mutateAsync({ id, action: "submitted", body: { reference: reference.trim(), url: url.trim() } })}
    >
      <Field label="Number of the report there" optional>
        <Input value={reference} onChange={(e) => setReference(e.target.value)} mono />
      </Field>
      <Field label="Address of the report there" optional>
        <Input value={url} onChange={(e) => setUrl(e.target.value)} type="url" placeholder="https://" />
      </Field>
    </FormDialog>
  );
}

function OutcomeDialog({ view: v, close }: { view: DisclosureView; close: () => void }) {
  const act = useReportAction();
  const r = v.report;
  const [f, setF] = React.useState({ outcome: r.outcome ?? "", note: r.outcome_note ?? "", bounty: r.bounty ?? "", cve: r.cve?.id ?? "" });
  return (
    <FormDialog
      open
      onOpenChange={(o) => !o && close()}
      title="Write down the answer"
      description="Duplicates and reports that do not apply count as not accepted. When too few are accepted, Kestiro pauses drafting."
      confirmLabel="Save"
      confirmingLabel="Saving…"
      disabled={!f.outcome && !f.note.trim()}
      onConfirm={() => act.mutateAsync({ id: r.id, action: "outcome", body: f })}
    >
      <Field label="Outcome" description={f.outcome ? undefined : "Leave it open when they only replied so far, and write down what they said."}>
        <Select
          options={Object.entries(outcomeWords).map(([value, w]) => ({ value, label: w.label }))}
          value={f.outcome || null}
          placeholder="Not decided yet"
          onValueChange={(x) => x && setF({ ...f, outcome: x })}
        />
      </Field>
      <Field label="Note" optional>
        <Textarea value={f.note} onChange={(e) => setF({ ...f, note: e.target.value })} autoGrow maxRows={8} />
      </Field>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Bounty" optional>
          <Input value={f.bounty} onChange={(e) => setF({ ...f, bounty: e.target.value })} />
        </Field>
        <Field label="CVE number" optional>
          <Input mono value={f.cve} onChange={(e) => setF({ ...f, cve: e.target.value })} placeholder="CVE-" />
        </Field>
      </div>
    </FormDialog>
  );
}

function FixedDialog({ view: v, close }: { view: DisclosureView; close: () => void }) {
  const act = useReportAction();
  const c = v.report.clock;
  const today = dateInputValue(0);
  const [f, setF] = React.useState({ day: c?.fix_at?.slice(0, 10) ?? today, version: c?.fix_version ?? "", url: c?.fix_url ?? "" });
  return (
    <FormDialog
      open
      onOpenChange={(o) => !o && close()}
      title="A fix is out"
      description="From this day the flaw may be made public. Give the version or the address of the fix, or both."
      confirmLabel="Save"
      confirmingLabel="Saving…"
      disabled={!f.day || !(f.version.trim() || f.url.trim())}
      onConfirm={() => act.mutateAsync({ id: v.report.id, action: "fixed", body: { at: f.day === today ? new Date().toISOString() : iso(f.day), version: f.version.trim(), url: f.url.trim() } })}
    >
      <Field label="Day">
        <Input type="date" value={f.day} max={today} onChange={(e) => setF({ ...f, day: e.target.value })} />
      </Field>
      <Field label="Fixed in version">
        <Input mono value={f.version} onChange={(e) => setF({ ...f, version: e.target.value })} />
      </Field>
      <Field label="Address of the fix">
        <Input type="url" value={f.url} onChange={(e) => setF({ ...f, url: e.target.value })} placeholder="https://" />
      </Field>
    </FormDialog>
  );
}

function ExtendDialog({ view: v, close }: { view: DisclosureView; close: () => void }) {
  const act = useReportAction();
  const [day, setDay] = React.useState("");
  const [reason, setReason] = React.useState("");
  return (
    <FormDialog
      open
      onOpenChange={(o) => !o && close()}
      title="Give more time"
      description="A deadline only moves later, and the reason is kept with the report."
      confirmLabel="Move the deadline"
      confirmingLabel="Moving…"
      disabled={!day || reason.trim().length < 10}
      onConfirm={() => act.mutateAsync({ id: v.report.id, action: "extend", body: { until: iso(day), reason: reason.trim() } })}
    >
      <Field label="New day">
        <Input type="date" value={day} min={(v.report.clock?.extended_to ?? v.report.clock?.deadline_at)?.slice(0, 10)} onChange={(e) => setDay(e.target.value)} />
      </Field>
      <Field label="Why">
        <Textarea value={reason} onChange={(e) => setReason(e.target.value)} autoGrow maxRows={6} />
      </Field>
    </FormDialog>
  );
}

/** The page as it will look, shown without any rights: no scripts, no forms, no links that open. */
function PreviewDialog({ id, close }: { id: string; close: () => void }) {
  const q = useDisclosurePreview(id);
  return (
    <Dialog open onOpenChange={(o) => !o && close()} size="lg" title="Public page" description="The file as Kestiro prepares it. You decide when anybody else sees it.">
      <QueryState query={q} what="this page" loadingLabel="Loading the page" errorTitle="Could not load the page">
        {(p) =>
          p.html ? <iframe title="Public page" sandbox="" srcDoc={p.html} className="h-[60vh] w-full rounded-control border border-border-1 bg-white" /> : <Banner tone="info" title="The page is empty" />
        }
      </QueryState>
    </Dialog>
  );
}
