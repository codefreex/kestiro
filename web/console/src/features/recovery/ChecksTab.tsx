import * as React from "react";
import { Link } from "react-router";
import { Button, Card, EmptyState, Stat } from "@kestiro/ui";
import { ArchiveRestore, BellRing, CreditCard, ListChecks, Plus, ShieldCheck, Table2, Timer } from "lucide-react";
import { QueryState } from "../../components/States";
import { plural } from "../../lib/words";
import { When } from "../protect/parts";
import { useChecks } from "./api";
import { CheckForm } from "./CheckForm";
import { CheckState, everyWords, failure, kindWords, took } from "./checkParts";
import type { CheckKind, RecoveryCheck } from "./types";

const icons: Record<CheckKind, React.ReactNode> = { backup: <ArchiveRestore />, watch: <BellRing />, compare: <CreditCard />, jobs: <ListChecks />, health: <Table2 /> };

/** One kind of recovery check: what is set up, how it is doing, and a way to add one. */
export function ChecksTab({ kind }: { kind: CheckKind }) {
  const w = kindWords[kind];
  const q = useChecks(kind);
  const [adding, setAdding] = React.useState(false);
  const add = (
    <Button variant="primary" icon={<Plus />} onClick={() => setAdding(true)}>
      {w.add}
    </Button>
  );
  const id = `checks-${kind}`;
  return (
    <section aria-labelledby={id} className="flex min-w-0 flex-col gap-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h2 id={id} className="text-heading text-text">
            {w.title}
          </h2>
          <p className="max-w-[72ch] text-body-sm text-text-2">{w.about}</p>
        </div>
        {q.data?.items.length ? add : null}
      </div>
      <QueryState
        query={q}
        loadingLabel={`Loading ${w.title.toLowerCase()}`}
        errorTitle={`Could not load ${w.title.toLowerCase()}`}
        what={w.title.toLowerCase()}
        isEmpty={(d) => d.items.length === 0}
        empty={<EmptyState icon={icons[kind]} title={w.empty} description={w.why} action={add} command={w.command} />}
      >
        {(d) => (
          <>
            {kind === "backup" ? <Proven checks={d.items} /> : null}
            <ul aria-label={w.title} className="grid grid-cols-1 gap-3 lg:grid-cols-2">
              {d.items.map((c) => (
                <CheckCard key={c.id} check={c} />
              ))}
            </ul>
          </>
        )}
      </QueryState>
      <CheckForm kind={kind} open={adding} onOpenChange={setAdding} />
    </section>
  );
}

/** The headline: the time a restore really took, from tests that passed. */
export function Proven({ checks }: { checks: RecoveryCheck[] }) {
  const tested = checks.filter((c) => c.proven_ms > 0);
  const slowest = tested.reduce<RecoveryCheck | undefined>((a, c) => (!a || c.proven_ms > a.proven_ms ? c : a), undefined);
  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
      <Stat
        label="Proven recovery time"
        value={slowest ? took(slowest.proven_ms) : "Not proven"}
        icon={<Timer />}
        hint={
          slowest?.proven_at ? (
            <>
              {tested.length > 1 ? `Slowest of ${tested.length} tested backups` : slowest.name}, restored <When iso={slowest.proven_at} />
            </>
          ) : (
            "No backup was restored yet. Until one is, nobody knows whether they work."
          )
        }
      />
      <Stat label="Backups that restore" value={`${tested.length} of ${checks.length}`} icon={<ShieldCheck />} hint={tested.length === checks.length ? "Every backup was restored at least once." : "Open a backup and test a restore."} />
    </div>
  );
}

function CheckCard({ check: c }: { check: RecoveryCheck }) {
  const run = c.last_run;
  return (
    <Card as="li" className="flex min-w-0 flex-col gap-2">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <h3 className="min-w-0 flex-1 basis-40 text-subheading text-text">
          <Link to={`/recovery/checks/${encodeURIComponent(c.id)}`} className="break-words text-text underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus">
            {c.name}
          </Link>
        </h3>
        <CheckState check={c} />
      </div>
      <p className="break-words text-body-sm text-text">
        {c.kind === "watch" && c.problem ? c.problem : run ? (run.status === "failed" ? failure(run) : run.summary) : c.kind === "watch" ? (c.looked_at ? `${plural(c.files, "file")} watched. Nothing unusual.` : "Kestiro looks for the first time now.") : "The first check runs now."}
      </p>
      <p className="text-label font-normal text-text-2">
        {c.kind === "watch" ? (
          c.looked_at ? (
            <>
              Last look <When iso={c.looked_at} />
            </>
          ) : (
            "Looks every few seconds"
          )
        ) : (
          <>
            {everyWords(c.every_minutes)}
            {run ? (
              <>
                {" · last check "}
                <When iso={run.started_at} />
              </>
            ) : null}
          </>
        )}
        {c.proven_ms ? ` · restores in ${took(c.proven_ms)}` : ""}
      </p>
    </Card>
  );
}
