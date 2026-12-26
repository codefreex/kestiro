import * as React from "react";
import { Banner, Button, Card, Field, Input, Select, UsageMeter } from "@kestiro/ui";
import { QueryState } from "../../components/States";
import { absoluteTime } from "../../lib/format";
import { Pill, Section } from "../findings/parts";
import { ReasonDialog } from "../protect/parts";
import { useDisclosureLog, useLiftPause, useLimit, useMailChannel, usePause, usePlatformKey, type DisclosureOverview, type DisclosurePause, type DisclosurePlatformLine } from "./api";
import { FormDialog, Frame, useRun } from "./parts";
import { acceptedText, logText, scopeName } from "./words";

/** Caps, the brake that pauses drafting when quality falls, keys, and the log of it all. */
export function Limits({ overview: o }: { overview: DisclosureOverview }) {
  const run = useRun();
  const mail = useMailChannel();
  const pause = usePause();
  const [stopAll, setStopAll] = React.useState(false);
  const all = o.pauses.some((p) => p.scope === "all" || !p.scope);
  return (
    <Frame
      section="limits"
      overview={o}
      actions={
        all ? undefined : (
          <Button variant="danger" onClick={() => setStopAll(true)}>
            Pause everything
          </Button>
        )
      }
    >
      <Section id="brake" title="Quality brake" description="Measured over the last 30 days, from 10 answers on. Duplicates and reports that do not apply count as not accepted.">
        <p className="text-body-sm font-medium text-text">{acceptedText(o.acceptance)}</p>
        <p className="text-body-sm text-text-2">Under 7 of 10 accepted, no new reports are drafted. Under 5 of 10, everything pauses. Only you can end a pause.</p>
        {o.pauses.length ? (
          <ul className="flex flex-col gap-2" aria-label="Pauses">
            {o.pauses.map((p) => (
              <PauseRow key={p.id} pause={p} />
            ))}
          </ul>
        ) : null}
      </Section>

      <ul className="grid gap-4 md:grid-cols-2 lg:grid-cols-3" aria-label="Platforms">
        {o.platforms.map((p) => (
          <PlatformCard key={p.id} line={p} />
        ))}
      </ul>

      <Section id="mail" title="Mail to vendors" description="Reports by mail go out through one of your mail channels, or are saved as a message that you send yourself.">
        <Field label="Send with">
          <Select
            className="max-w-[420px]"
            options={[{ value: "", label: "Save the message, I send it myself" }, ...o.mail_channels.map((c) => ({ value: c.id, label: c.name }))]}
            value={o.mail_channel}
            onValueChange={(v) => void run(() => mail.mutateAsync({ channel_id: v ?? "" }), "Saved the mail channel")}
          />
        </Field>
      </Section>

      <Log />
      <ReasonDialog
        open={stopAll}
        onOpenChange={setStopAll}
        title="Pause everything?"
        description="Nothing is drafted or sent until you end the pause."
        hint="Written to the log."
        confirmLabel="Pause everything"
        confirmingLabel="Pausing…"
        tone="danger"
        onConfirm={(reason) => pause.mutateAsync({ platform: "", reason })}
      />
    </Frame>
  );
}

function PauseRow({ pause: p }: { pause: DisclosurePause }) {
  const lift = useLiftPause();
  const [open, setOpen] = React.useState(false);
  const wait = new Date(p.liftable_at).getTime() > Date.now();
  return (
    <li className="flex flex-wrap items-center gap-3 rounded-control border border-border-1 p-3">
      <div className="min-w-0 flex-1 basis-60">
        <p className="text-body-sm font-medium text-text">
          {scopeName(p.scope)}: {p.kind === "brake" ? "paused by the quality brake" : `paused by ${p.paused_by}`}
        </p>
        <p className="text-body-sm text-text-2">
          {p.reason} · since {absoluteTime(p.paused_at)}
          {wait ? ` · can end from ${absoluteTime(p.liftable_at)}` : ""}
        </p>
      </div>
      <Button size="sm" disabled={wait} onClick={() => setOpen(true)}>
        End the pause
      </Button>
      <ReasonDialog
        open={open}
        onOpenChange={setOpen}
        title="End the pause?"
        description="Say what changed, so the next reports are better."
        hint="Written to the log."
        confirmLabel="End the pause"
        confirmingLabel="Ending…"
        onConfirm={(reason) => lift.mutateAsync({ id: p.id, reason })}
      />
    </li>
  );
}

function PlatformCard({ line: p }: { line: DisclosurePlatformLine }) {
  const [open, setOpen] = React.useState<"limit" | "key" | "pause">();
  const pause = usePause();
  const limit = useLimit();
  const store = usePlatformKey();
  const [n, setN] = React.useState(String(p.cap.limit));
  const [secret, setSecret] = React.useState("");
  const close = () => {
    setOpen(undefined);
    setSecret("");
  };
  const num = Number(n);
  return (
    <Card as="li" padding="md" className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-body font-medium text-text">{p.name}</h2>
        {p.paused ? <Pill status="stopped">Paused</Pill> : p.key_help ? <Pill status={p.connected ? "done" : "idle"}>{p.connected ? "Key stored" : p.needs_key ? "Needs a key" : "No key"}</Pill> : null}
      </div>
      <UsageMeter label="Sent today" used={p.cap.used} limit={p.cap.limit} hint={p.cap.next || `At most ${p.cap.earned} a day with your results so far`} />
      {p.cap.unclear ? <p className="text-body-sm text-text">{p.cap.unclear} of them got no clear answer. They may have arrived, so they count.</p> : null}
      <p className="text-body-sm text-text-2">{acceptedText(p.acceptance)}</p>
      <p className="text-body-sm text-text-2">{p.submit_note}</p>
      <div className="mt-auto flex flex-wrap gap-2">
        <Button size="sm" aria-label={`Change the limit for ${p.name}`} onClick={() => setOpen("limit")}>
          Change limit
        </Button>
        {p.key_help ? (
          <Button size="sm" variant="ghost" aria-label={`${p.connected ? "Replace" : "Add"} the key for ${p.name}`} onClick={() => setOpen("key")}>
            {p.connected ? "Replace key" : "Add key"}
          </Button>
        ) : null}
        {p.paused ? null : (
          <Button size="sm" variant="ghost" aria-label={`Pause ${p.name}`} onClick={() => setOpen("pause")}>
            Pause
          </Button>
        )}
      </div>
      <FormDialog
        open={open === "limit"}
        onOpenChange={(x) => !x && close()}
        size="sm"
        title={`Daily limit for ${p.name}`}
        description={`Up to ${p.cap.earned} a day. More is possible when more of your reports are accepted.`}
        confirmLabel="Save limit"
        confirmingLabel="Saving…"
        disabled={!n || !Number.isInteger(num) || num < 0 || num > p.cap.earned}
        onConfirm={() => limit.mutateAsync({ id: p.id, limit: num })}
      >
        <Field label="Reports a day">
          <Input type="number" min={0} max={p.cap.earned} value={n} onChange={(e) => setN(e.target.value)} />
        </Field>
      </FormDialog>
      <FormDialog
        open={open === "key"}
        onOpenChange={(x) => !x && close()}
        title={`Key for ${p.name}`}
        description="Kept in the key store of this computer. It is never shown again."
        confirmLabel="Save key"
        confirmingLabel="Saving…"
        disabled={!secret.trim()}
        onConfirm={() => store.mutateAsync({ id: p.id, value: secret.trim() })}
      >
        <Field label="Key" description={p.key_help}>
          <Input type="password" autoComplete="off" mono value={secret} onChange={(e) => setSecret(e.target.value)} />
        </Field>
      </FormDialog>
      <ReasonDialog
        open={open === "pause"}
        onOpenChange={(x) => !x && close()}
        title={`Pause ${p.name}?`}
        description="Nothing is drafted for it or sent to it until you end the pause."
        hint="Written to the log."
        confirmLabel="Pause"
        confirmingLabel="Pausing…"
        onConfirm={(reason) => pause.mutateAsync({ platform: p.id, reason })}
      />
    </Card>
  );
}

function Log() {
  const q = useDisclosureLog();
  return (
    <Section id="log" title="Log" description="Every step and every refused attempt. Entries are chained, so a changed or missing one shows.">
      <QueryState query={q} what="the log" loadingLabel="Loading the log" errorTitle="Could not load the log" isEmpty={(d) => d.entries.length === 0} empty={<p className="text-body-sm text-text-2">Nothing has happened yet.</p>}>
        {(d) => (
          <>
            {d.broken ? (
              <Banner tone="danger" title={`The log is not complete from entry ${d.broken} on`}>
                Somebody changed or removed an entry. Check who can write to this computer.
              </Banner>
            ) : (
              <p className="text-body-sm text-text-2">{d.checked} entries checked, none changed.</p>
            )}
            <ul className="flex max-h-96 flex-col overflow-auto" aria-label="Log entries" tabIndex={0}>
              {d.entries.map((e) => (
                <li key={e.seq} className="flex flex-wrap gap-x-3 border-b border-border-1 py-2 text-body-sm last:border-b-0">
                  <span className={e.kind === "refused" ? "font-medium text-critical" : "text-text"}>{logText(e.kind)}</span>
                  <span className="min-w-0 break-all text-text-2">{typeof e.detail?.why === "string" ? e.detail.why : e.subject}</span>
                  <span className="ml-auto text-text-2">
                    {e.actor} · {absoluteTime(e.at)}
                  </span>
                </li>
              ))}
            </ul>
          </>
        )}
      </QueryState>
    </Section>
  );
}
