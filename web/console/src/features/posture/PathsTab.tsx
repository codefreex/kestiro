import { Badge, Banner, EmptyState, GlyphAllClear, Stat, cn } from "@kestiro/ui";
import { Check, CircleDashed, Flag, Route as RouteIcon, ShieldCheck } from "lucide-react";
import { QueryState } from "../../components/States";
import { plural } from "../../lib/words";
import { When } from "../protect/parts";
import { useExposureMap } from "./api";
import { FindingLink, Section, sentence } from "./parts";
import type { AttackPath, ExposureMap, PathStep } from "./types";

/** The ways from outside to the systems that matter most, step by step. */
export function PathsTab() {
  const q = useExposureMap();
  return (
    <QueryState
      query={q}
      loadingLabel="Working out the paths"
      errorTitle="Could not work out the paths"
      what="the attack paths"
      isEmpty={(d) => d.nodes === 0}
      empty={<EmptyState icon={<RouteIcon />} title="No map yet" description="Kestiro makes the map from connected accounts, website tests and your projects." command="kestiro coverage paths" />}
    >
      {(d) => <View d={d} />}
    </QueryState>
  );
}

function View({ d }: { d: ExposureMap }) {
  const proven = d.paths.filter((p) => p.label === "evidence_backed").length;
  return (
    <div className="flex flex-col gap-6">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat label="Paths to what matters most" value={d.paths.length} hint={d.paths.length ? `${proven} proven at every step` : undefined} />
        <Stat label="Systems" value={d.kinds.assets + d.kinds.data} hint={`${d.kinds.critical} matter most`} />
        <Stat label="People and programs" value={d.kinds.identities} hint={plural(d.kinds.software, "piece of software", "pieces of software")} />
        <Stat label="From accounts" value={d.accounts} hint={d.oldest_at ? <>oldest check <When iso={d.oldest_at} /></> : undefined} />
      </div>
      {d.assumed.length ? (
        <Banner tone="info" icon={<Flag />} title="Nobody named the systems that matter most">
          Kestiro took {d.assumed.join(", ")}. Name them in the settings of the account.
        </Banner>
      ) : null}
      {d.unknown.length ? (
        <Banner tone="warn" title="Some systems are in no connected account">
          No path can be shown to {d.unknown.join(", ")}.
        </Banner>
      ) : null}
      {!d.complete ? (
        <Banner tone="warn" title="There may be more paths">
          The map is too large to follow every way. The most important ones are shown.
        </Banner>
      ) : null}
      {d.chokes.length ? (
        <Section id="chokes" title="Repair these first" about="Each of these closes the most paths at once.">
          <ol className="flex flex-col divide-y divide-border-1 overflow-hidden rounded-panel border border-border-1 bg-card">
            {d.chokes.map((c) => (
              <li key={`${c.step.from} ${c.step.to}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3 text-body-sm">
                <span className="min-w-0 flex-1 basis-60 break-words text-text">
                  {sentence(c.step.text)}
                  <span className="block text-text-2">
                    From {c.step.from_name} to {c.step.to_name}
                  </span>
                </span>
                <span className="text-text-2">closes {plural(c.paths, "path")}</span>
                <FindingLink id={c.step.finding} uid={c.step.finding_uid} />
              </li>
            ))}
          </ol>
        </Section>
      ) : null}
      <Section id="paths" title="Attack paths" about="Proven means that every step has signed proof. Possible means that at least one step was not proven.">
        {d.paths.length ? (
          <ul aria-label="Attack paths" className="flex flex-col gap-3">
            {d.paths.map((p, n) => (
              <li key={`${p.start} ${p.target} ${p.steps.map((s) => s.to).join(" ")}`}>
                <Path p={p} open={n === 0} />
              </li>
            ))}
          </ul>
        ) : (
          <EmptyState glyph={d.complete && d.unread.length === 0 ? <GlyphAllClear /> : undefined} icon={d.complete && d.unread.length === 0 ? undefined : <RouteIcon />} title="No path from outside found" description="Kestiro found no way from outside to a system that matters most, in what it could read." />
        )}
      </Section>
      {d.unread.length ? (
        <Section id="unread" title="Not on the map" about="Kestiro could not read these, so a path through them would be missing here.">
          <ul className="flex flex-col divide-y divide-border-1 overflow-hidden rounded-panel border border-border-1 bg-card">
            {d.unread.map((g) => (
              <li key={`${g.account} ${g.what}`} className="px-4 py-3 text-body-sm">
                <span className="block font-medium text-text">
                  {g.account}: {g.what}
                </span>
                <span className="block break-words text-text-2">{g.why}</span>
              </li>
            ))}
          </ul>
        </Section>
      ) : null}
    </div>
  );
}

function Path({ p, open }: { p: AttackPath; open: boolean }) {
  const proven = p.label === "evidence_backed";
  return (
    <details open={open} className="overflow-hidden rounded-panel border border-border-1 bg-card">
      <summary className="flex cursor-pointer list-none flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3 hover:bg-hover focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-focus [&::-webkit-details-marker]:hidden">
        <span className="min-w-0 flex-1 basis-60 break-words text-body-sm font-medium text-text">
          {p.start} to {p.target}
        </span>
        <Badge tone={proven ? "critical" : "outline"}>{proven ? "Proven" : "Possible"}</Badge>
        <span className="text-body-sm text-text-2">{plural(p.steps.length, "step")}</span>
      </summary>
      <div className="flex flex-col gap-3 px-4 pb-4 pt-1">
        <ol aria-label={`Steps to ${p.target}`} className="flex flex-col">
          {p.steps.map((s, n) => (
            <Step key={`${s.from} ${s.to}`} s={s} last={n === p.steps.length - 1} />
          ))}
        </ol>
        {p.controls.length ? (
          <p className="flex items-start gap-2 text-body-sm text-text">
            <ShieldCheck aria-hidden className="mt-0.5 size-4 shrink-0 text-success" />
            <span className="min-w-0 break-words">In the way: {p.controls.join(", ")}</span>
          </p>
        ) : null}
      </div>
    </details>
  );
}

function Step({ s, last }: { s: PathStep; last: boolean }) {
  return (
    <li className="flex min-w-0 gap-3">
      <span aria-hidden className="flex flex-col items-center">
        <span className={cn("mt-0.5 flex size-5 shrink-0 items-center justify-center rounded-full [&_svg]:size-3.5", s.proven ? "bg-critical-bg text-critical" : "bg-hover text-text-2")}>{s.proven ? <Check /> : <CircleDashed />}</span>
        {last ? null : <span className="w-px flex-1 bg-border-2" />}
      </span>
      <span className={cn("min-w-0 flex-1 text-body-sm", last ? "" : "pb-4")}>
        <span className="block break-words text-text">{s.text}</span>
        <span className="block text-text-2">
          {s.proven ? "Signed proof" : "No signed proof"}
          {s.finding ? (
            <>
              . Repairing <FindingLink id={s.finding} uid={s.finding_uid} /> closes this step.
            </>
          ) : null}
        </span>
      </span>
    </li>
  );
}
