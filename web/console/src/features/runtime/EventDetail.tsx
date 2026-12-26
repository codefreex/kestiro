import * as React from "react";
import { Link } from "react-router";
import { Badge, Button, CodeBlock, SeverityShape, Sheet } from "@kestiro/ui";
import type { ActorKind, RuntimeEvent } from "../../api";
import { absoluteTime } from "../../lib/format";
import { severityWords } from "../../lib/words";
import { Detail, Details } from "../protect/parts";
import { MarkDialog } from "../protection-tests/LimitsView";
import { subjectHref } from "../protect/words";

const actorWords: Record<ActorKind, string> = { agent: "An AI agent", human: "A person", kestiro: "Kestiro", system: "A program", unknown: "Not known" } as Record<ActorKind, string>;

const credentialWords: Record<string, string> = { bearer: "Access token", basic: "User name and password", api_key: "API key", session: "Signed-in session" };

const text = (v: unknown): string => (typeof v === "string" || typeof v === "number" ? String(v) : Array.isArray(v) ? v.filter((x) => typeof x === "string").join(", ") : "");

/** True when there is more to say about an event than its row shows. */
export function hasDetail(e: RuntimeEvent): boolean {
  return e.kind.startsWith("runtime.") && !!e.payload;
}

/** What Kestiro knows about one event: who did it, with which program and which credential, and what was tried. */
export function EventDetail({ event: e, onClose }: { event: RuntimeEvent | null; onClose: () => void }) {
  return (
    <Sheet open={!!e} onOpenChange={(o) => !o && onClose()} title={e?.title ?? "Event"} description={e ? absoluteTime(e.ts) : undefined}>
      {e ? <Body event={e} /> : null}
    </Sheet>
  );
}

function Body({ event: e }: { event: RuntimeEvent }) {
  const p = e.payload ?? {};
  const ran = text(p.program) ? `${text(p.program)}${text(p.process_id) ? ` (process ${text(p.process_id)})` : ""}${text(p.process_user) ? `, run by ${text(p.process_user)}` : ""}` : "";
  const app = text(p.app); // the app that was attacked reports its own program, which did not do it
  const startedBy = text(p.started_by);
  const credential = text(p.credential_kind);
  const request = [text(p.method), text(p.path)].filter(Boolean).join(" ");
  const finding = subjectHref(e.subject);
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center gap-2">
        {e.severity && e.severity !== "info" ? (
          <Badge tone={e.severity} icon={<SeverityShape severity={e.severity} />}>
            {severityWords[e.severity]}
          </Badge>
        ) : null}
        {e.summary ? <Badge tone="outline">{e.summary}</Badge> : null}
      </div>
      <section aria-labelledby="who-title" className="flex flex-col gap-2">
        <h3 id="who-title" className="text-body-sm font-semibold text-text">
          Who did it
        </h3>
        <Details>
          <Detail term="Who">
            {actorWords[e.actor_kind] ?? "Not known"}
            {e.agent_id ? ` (${e.agent_id})` : ""}
          </Detail>
          {text(p.who_basis) ? <Detail term="How we know">{text(p.who_basis)}</Detail> : null}
          {ran && !app ? <Detail term="Program">{ran}</Detail> : null}
          {startedBy ? <Detail term="Started by">{startedBy}</Detail> : null}
          {credential ? (
            <Detail term="Credential">
              {credentialWords[credential] ?? credential}
              {text(p.credential_subject) ? ` of ${text(p.credential_subject)}` : ""}
              {text(p.credential_fingerprint) ? (
                <span className="block text-label font-normal text-text-2">
                  Fingerprint <span className="font-mono">{text(p.credential_fingerprint)}</span>. Kestiro never keeps the credential itself.
                </span>
              ) : null}
            </Detail>
          ) : null}
          {text(p.user) ? <Detail term="Account">{text(p.user)}</Detail> : null}
          {text(p.client) ? <Detail term="Address">{text(p.client)}</Detail> : null}
          {text(p.session_id) ? (
            <Detail term="Agent session">
              <Link className="text-link underline-offset-2 hover:underline" to={`/agents/sessions/${encodeURIComponent(text(p.session_id))}`}>
                {text(p.session_id)}
              </Link>
            </Detail>
          ) : null}
        </Details>
      </section>
      <section aria-labelledby="what-title" className="flex flex-col gap-2">
        <h3 id="what-title" className="text-body-sm font-semibold text-text">
          What was tried
        </h3>
        <Details>
          {request ? (
            <Detail term="Request">
              <span className="font-mono text-label break-all">{request}</span>
            </Detail>
          ) : null}
          {text(p.param) ? (
            <Detail term="Field">
              {text(p.param)}
              {text(p.where) ? ` (${text(p.where)})` : ""}
            </Detail>
          ) : null}
          {text(p.call) ? <Detail term="Reached">{text(p.call)}</Detail> : null}
          {app ? (
            <Detail term="App">
              {app}
              {ran ? <span className="block text-label font-normal text-text-2">{ran}</span> : null}
            </Detail>
          ) : null}
          {text(p.log_source) ? <Detail term="Log source">{text(p.log_source)}</Detail> : null}
          {text(p.rule_id) ? (
            <Detail term="Rule">
              <span className="font-mono text-label">{text(p.rule_id)}</span>
            </Detail>
          ) : null}
        </Details>
        {text(p.sample) ? <CodeBlock code={text(p.sample)} label="Part of the value" wrap maxHeight={160} /> : null}
        {finding ? (
          <Link className="text-body-sm text-link underline-offset-2 hover:underline" to={finding}>
            Open {e.subject?.label}
          </Link>
        ) : null}
      </section>
      {text(p.event_id) && e.source !== "log" ? <WrongAlarm record={text(p.event_id)} /> : null}
    </div>
  );
}

/** Ordinary use that was stopped by mistake. Enough of them set the layer back to record only. */
function WrongAlarm({ record }: { record: string }) {
  const [open, setOpen] = React.useState(false);
  return (
    <div className="flex flex-wrap items-center gap-3 border-t border-border-1 pt-4">
      <Button size="sm" onClick={() => setOpen(true)}>
        This was a wrong alarm
      </Button>
      <p className="text-label font-normal text-text-2">Too many of them set the layer back to record only.</p>
      <MarkDialog open={open} onOpenChange={setOpen} record={record} />
    </div>
  );
}
