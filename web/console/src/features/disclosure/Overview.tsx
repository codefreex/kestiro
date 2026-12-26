import * as React from "react";
import { Link } from "react-router";
import { Banner, Button, ConfirmDialog, EmptyState, Stat } from "@kestiro/ui";
import { CalendarClock, HeartHandshake, Inbox, Send, ShieldCheck } from "lucide-react";
import { plural } from "../../lib/words";
import { Facts, Section } from "../findings/parts";
import { useTurn, type DisclosureOverview } from "./api";
import { Frame, LinkText, useRun } from "./parts";
import { acceptedText, daysLeft, minutes, scopeName } from "./words";

const promises = [
  ["You send, Kestiro prepares", "Every report, mail, CVE request and public page waits until you have read it and confirm that one item with your device."],
  ["Only with written permission", "Live tests run only inside the scope and rules of a programme you confirmed. Unknown counts as no."],
  ["Your own findings stay apart", "Disclosure keeps its own files. It cannot see the findings of your own projects."],
] as const;

export function Overview({ data }: { data: DisclosureOverview }) {
  const turn = useTurn();
  const run = useRun();
  const [off, setOff] = React.useState(false);

  if (!data.on) {
    return (
      <Frame section="" overview={data}>
        <EmptyState
          icon={<HeartHandshake />}
          title="Help open-source projects and bug bounty programmes"
          description="Kestiro looks for flaws in a local copy of a project, reproduces them, writes a fix with a test and prepares the report. Nothing leaves this computer until you confirm it."
          action={
            <Button variant="primary" loading={turn.isPending} loadingLabel="Turning on…" onClick={() => void run(() => turn.mutateAsync(true), "Turned Disclosure on")}>
              Turn on Disclosure
            </Button>
          }
          command="kestiro disclose on"
        />
        <ul className="grid gap-4 md:grid-cols-3" aria-label="How it works">
          {promises.map(([t, d]) => (
            <li key={t} className="flex flex-col gap-1 rounded-card border border-border-1 p-4">
              <h2 className="text-body font-medium text-text">{t}</h2>
              <p className="text-body-sm text-text-2">{d}</p>
            </li>
          ))}
        </ul>
      </Frame>
    );
  }

  const n = data.reports;
  const waiting = (n.review ?? 0) + (n.ready ?? 0) + (n.handed ?? 0);
  return (
    <Frame
      section=""
      overview={data}
      actions={
        <Button onClick={() => setOff(true)} variant="ghost">
          Turn off
        </Button>
      }
    >
      {data.stopped ? (
        <Banner tone="danger" title="Agents are stopped">
          Nothing is researched, drafted or sent until you let agents run again. {data.stopped}
        </Banner>
      ) : null}
      {data.pauses.map((p) => (
        <Banner key={p.id} tone="warn" title={p.scope === "all" || !p.scope ? "Disclosure is paused" : `${scopeName(p.scope)} is paused`} action={<LinkText to="/disclosure/limits">See limits</LinkText>}>
          {p.reason}
        </Banner>
      ))}
      {data.programmes_changed > 0 ? (
        <Banner tone="warn" title={`${plural(data.programmes_changed, "programme")} changed`} action={<LinkText to="/disclosure/programmes">Look at the changes</LinkText>}>
          Tests are off for them until you accept the new scope or rules.
        </Banner>
      ) : null}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Stat label="Waiting for you" value={waiting} icon={<Inbox />} hint={waiting ? <LinkText to="/disclosure/review">Open the review list</LinkText> : "Nothing to read"} />
        <Stat label="Sent, no answer yet" value={n.sent ?? 0} icon={<Send />} hint={<LinkText to="/disclosure/tracker">Open the tracker</LinkText>} />
        <Stat label="Answers, last 30 days" value={data.acceptance.counted} icon={<ShieldCheck />} hint={acceptedText(data.acceptance)} />
        <Stat
          label="Fixes sent"
          value={data.ledger.fixes_sent}
          icon={<HeartHandshake />}
          hint={`${plural(data.ledger.fixed, "flaw")} fixed in ${plural(data.ledger.projects, "project")}`}
        />
      </div>

      <div className="grid gap-5 lg:grid-cols-2">
        <Section id="next" title="Next deadlines" description="A flaw is made public 90 days after the report, or when it is fixed.">
          {data.next.length === 0 ? (
            <p className="text-body-sm text-text-2">No deadline is running.</p>
          ) : (
            <ul className="flex flex-col">
              {data.next.map((d) => (
                <li key={d.report} className="flex min-h-11 flex-wrap items-center gap-x-3 gap-y-1 border-b border-border-1 py-2 last:border-b-0">
                  <CalendarClock aria-hidden className="size-4 shrink-0 text-text-2" />
                  <Link to={`/disclosure/reports/${encodeURIComponent(d.report)}`} className="min-w-0 flex-1 text-body-sm font-medium text-text hover:text-link">
                    {d.title}
                  </Link>
                  <span className={d.days <= 7 ? "text-body-sm text-medium" : "text-body-sm text-text-2"}>{daysLeft(d.at)}</span>
                </li>
              ))}
            </ul>
          )}
        </Section>
        <Section id="state" title="How it is going">
          <Facts
            items={[
              ["Programmes", <LinkText key="p" to="/disclosure/programmes">{data.programmes}</LinkText>],
              ["Time to read a report", data.median_review_seconds ? `${minutes(data.median_review_seconds)}, half of them faster` : "Not known yet"],
              ["Public pages", <LinkText key="l" to="/disclosure/publishing">{data.ledger.findings.length}</LinkText>],
              ["CVE numbers", data.ledger.cves],
              data.ledger.median_days_to_fix !== undefined && ["Days until a fix", `${data.ledger.median_days_to_fix}, half of them faster`],
            ]}
          />
        </Section>
      </div>

      <ConfirmDialog
        open={off}
        onOpenChange={setOff}
        title="Turn Disclosure off?"
        description="Running research stops. Reports, deadlines and pages stay as they are."
        undoNote="You can turn it on again at any time."
        confirmLabel="Turn off"
        confirmingLabel="Turning off…"
        onConfirm={async () => {
          await run(() => turn.mutateAsync(false), "Turned Disclosure off");
        }}
      />
    </Frame>
  );
}
