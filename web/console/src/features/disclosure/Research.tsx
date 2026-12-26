import * as React from "react";
import { Badge, Button, Card, ConfirmDialog, EmptyState, Field, Input, Select, SeverityBadge } from "@kestiro/ui";
import { FolderSearch } from "lucide-react";
import { pageItems } from "../../api/hooks/paged";
import { QueryState } from "../../components/States";
import { relativeTime } from "../../lib/format";
import { plural } from "../../lib/words";
import { Pill, Section } from "../findings/parts";
import { isRunning, useProgrammes, useRemoveCopy, useResearch, useStartResearch, useStopResearch, type DisclosureCopy, type DisclosureOverview } from "./api";
import { Frame, LinkText, useRun } from "./parts";
import { copyStateWords } from "./words";

export function Research({ overview }: { overview: DisclosureOverview }) {
  const q = useResearch();
  return (
    <Frame section="research" overview={overview}>
      <StartForm disabled={!!overview.stopped} />
      <QueryState
        query={q}
        what="research"
        loadingLabel="Loading research"
        errorTitle="Could not load research"
        isEmpty={(d) => d.items.length === 0}
        empty={
          <EmptyState
            icon={<FolderSearch />}
            title="No research yet"
            description="Give the address of an open-source project. Kestiro works on a copy on this computer, so nothing reaches the project before you send a report."
          />
        }
      >
        {(d) => (
          <ul className="flex flex-col gap-3" aria-label="Research">
            {d.items.map((c) => (
              <CopyCard key={c.id} copy={c} />
            ))}
          </ul>
        )}
      </QueryState>
    </Frame>
  );
}

/** The most flaws one run tries to reproduce, and the most it lists without a report. */
const mostProve = 100;
const mostHeld = 200;

function StartForm({ disabled }: { disabled: boolean }) {
  const start = useStartResearch();
  const programmes = useProgrammes();
  const run = useRun();
  const [repo, setRepo] = React.useState("");
  const [programme, setProgramme] = React.useState("");
  const [budget, setBudget] = React.useState("");
  const [most, setMost] = React.useState("");
  const amount = Number(budget);
  const bad = !!budget && !(amount > 0);
  const count = Number(most);
  const badCount = !!most && !(Number.isInteger(count) && count >= 1 && count <= mostProve);
  const off = disabled || !repo.trim() || bad || badCount;
  const choices = pageItems(programmes.data).filter((p) => p.platform !== "github" && p.state === "active");
  return (
    <Section id="start" title="Research an open-source project" description="Runs on a local copy: look for flaws, reproduce them, write a fix with a test, draft the report.">
      <form
        className="flex flex-col gap-4"
        onSubmit={async (e) => {
          e.preventDefault();
          if (off) return;
          if (await run(() => start.mutateAsync({ repo: repo.trim(), program_id: programme || undefined, max_prove: most ? count : undefined, budget_usd: budget ? amount : undefined }), "Started the research")) setRepo("");
        }}
      >
        <Field label="Address of the project">
          <Input type="url" mono value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="https://github.com/owner/project" />
        </Field>
        <div className="grid gap-4 sm:grid-cols-3">
          <Field label="Report to" description="The project itself, or a programme that covers it.">
            <Select options={[{ value: "", label: "The maintainers" }, ...choices.map((p) => ({ value: p.id, label: p.name }))]} value={programme} onValueChange={(v) => setProgramme(v ?? "")} />
          </Field>
          <Field label="Flaws to try" optional description="The worst first. 10 if you leave it empty." error={badCount ? `Enter a whole number from 1 to ${mostProve}.` : undefined}>
            <Input inputMode="numeric" value={most} onChange={(e) => setMost(e.target.value)} />
          </Field>
          <Field label="Spend at most" optional description="Model costs in US dollars." error={bad ? "Enter an amount above 0." : undefined}>
            <Input inputMode="decimal" leading="$" value={budget} onChange={(e) => setBudget(e.target.value)} />
          </Field>
        </div>
        <Button type="submit" variant="primary" className="self-start" loading={start.isPending} loadingLabel="Starting…" disabled={off}>
          Start research
        </Button>
      </form>
    </Section>
  );
}

export function CopyCard({ copy: c }: { copy: DisclosureCopy }) {
  const run = useRun();
  const stop = useStopResearch();
  const remove = useRemoveCopy();
  const [ask, setAsk] = React.useState(false);
  const state = copyStateWords[c.state];
  const running = isRunning(c);
  const name = c.target ?? c.repo.replace(/^https?:\/\//, "");
  const kind = c.kind === "live" ? "Live test" : [c.licence, c.package?.version].filter(Boolean).join(" · ") || "Open-source project";
  return (
    <Card as="li" padding="md" className="flex flex-col gap-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h2 className="text-body font-medium break-all text-text">{name}</h2>
          <p className="text-body-sm text-text-2">
            {kind} · started {relativeTime(c.created_at)}
          </p>
        </div>
        <StatusLine running={running} label={state.label} pill={state.pill} />
      </div>
      {c.note ? <p className="text-body-sm break-words text-text-2">{c.note}</p> : null}
      {!running || c.found ? (
        <div className="flex flex-wrap gap-2">
          <Badge>{plural(c.found, "flaw")} found</Badge>
          <Badge tone={c.proven ? "verified" : "neutral"}>{c.proven} reproduced</Badge>
          {c.not_tried ? <Badge tone="medium">{c.not_tried} not tried</Badge> : null}
          <Badge tone={c.reports.length ? "success" : "neutral"}>{plural(c.reports.length, "report")}</Badge>
        </div>
      ) : null}
      {c.reports.length ? (
        <ul className="flex flex-col gap-1 text-body-sm">
          {c.reports.map((r, i) => (
            <li key={r}>
              <LinkText to={`/disclosure/reports/${encodeURIComponent(r)}`}>{c.reports.length > 1 ? `Read report ${i + 1}` : "Read the report"}</LinkText>
            </li>
          ))}
        </ul>
      ) : null}
      {c.not_tried ? (
        <p className="text-body-sm text-text-2">
          One run tries at most {plural(c.max_prove, "flaw")}, the worst first.{c.max_prove < mostProve ? " To try more, start the research again with a higher number." : null}
        </p>
      ) : null}
      {c.held?.length ? (
        <details>
          <summary className="cursor-pointer text-body-sm text-link">{plural(c.held.length, "flaw")} without a report</summary>
          <ul className="mt-2 flex flex-col gap-2">
            {c.held.map((h) => (
              <li key={h.finding} className="flex flex-col gap-1 rounded-control border border-border-1 p-3">
                <span className="flex flex-wrap items-center gap-2 text-body-sm font-medium text-text">
                  <SeverityBadge severity={h.severity} /> {h.title}
                </span>
                <span className="text-body-sm text-text-2">{h.why}</span>
              </li>
            ))}
          </ul>
          {c.held.length >= mostHeld ? <p className="mt-2 text-body-sm text-text-2">Only the first {mostHeld} are listed.</p> : null}
        </details>
      ) : null}
      {running ? (
        <Button size="sm" className="self-start" loading={stop.isPending} loadingLabel="Stopping…" onClick={() => void run(() => stop.mutateAsync(c.id), "Stopped the research")}>
          Stop
        </Button>
      ) : (
        <Button size="sm" variant="ghost" className="self-start" onClick={() => setAsk(true)}>
          Remove the copy
        </Button>
      )}
      <ConfirmDialog
        open={ask}
        onOpenChange={setAsk}
        title={`Remove the copy of ${name}?`}
        description="The files of the copy are deleted. Reports and their proof stay."
        undoNote="You can research the project again."
        confirmLabel="Remove the copy"
        confirmingLabel="Removing…"
        onConfirm={async () => {
          await run(() => remove.mutateAsync(c.id), "Removed the copy");
        }}
      />
    </Card>
  );
}

/** Announces each step while research runs, so nobody has to watch the page. */
function StatusLine({ running, label, pill }: { running: boolean; label: string; pill: (typeof copyStateWords)[DisclosureCopy["state"]]["pill"] }) {
  return (
    <span role={running ? "status" : undefined}>
      <Pill status={pill}>{label}</Pill>
    </span>
  );
}
