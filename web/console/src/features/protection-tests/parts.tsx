import * as React from "react";
import { Badge, cn, type BadgeTone } from "@kestiro/ui";
import { AppWindow, Bot, Cable, Globe, History, OctagonX, Package, ScrollText, Server, ShieldQuestion, Siren, type LucideIcon } from "lucide-react";
import type { AttackTechnique, ProtectionTestRun, TestOutcome } from "./api";

export function Section({ id, title, about, action, children }: { id: string; title: string; about: string; action?: React.ReactNode; children: React.ReactNode }) {
  return (
    <section aria-labelledby={id} className="flex flex-col gap-3">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h2 id={id} className="text-heading text-text">
            {title}
          </h2>
          <p className="max-w-[72ch] text-body-sm text-text-2">{about}</p>
        </div>
        {action}
      </div>
      {children}
    </section>
  );
}

const areaIcons: Record<string, LucideIcon> = {
  edge: Globe,
  app: AppWindow,
  host: Server,
  agents: Bot,
  packages: Package,
  policy: ScrollText,
  decoys: Siren,
  outgoing: Cable,
  stop: OctagonX,
  recovery: History,
};

export function AreaIcon({ area, className }: { area: string; className?: string }) {
  const Icon = areaIcons[area] ?? ShieldQuestion;
  return (
    <span aria-hidden className={cn("mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-menu bg-hover text-text-2 [&_svg]:size-4", className)}>
      <Icon />
    </span>
  );
}

/** MITRE ids, for reports. */
export function Techniques({ items }: { items: AttackTechnique[] | null }) {
  if (!items?.length) return null;
  return (
    <ul aria-label="What this stands for" className="flex flex-wrap gap-1.5 pt-0.5">
      {items.map((t) => (
        <li key={t.id} className="max-w-full">
          <Badge tone="outline" title={t.list} className="max-w-full">
            <span className="truncate">
              <span className="font-mono">{t.id}</span> {t.name}
            </span>
          </Badge>
        </li>
      ))}
    </ul>
  );
}

const tones: Record<TestOutcome, BadgeTone> = {
  stopped: "success",
  noticed: "success",
  let_through: "success",
  missed: "critical",
  not_running: "critical",
  switched_off: "high",
  wrong_alarm: "high",
  broken: "medium",
  skipped: "neutral",
  ended: "neutral",
};

/** Good results are green whatever they are called; a layer that only recorded where it should block is not good. */
export function outcomeTone(outcome: TestOutcome, good: boolean, counts: boolean): BadgeTone {
  if (!counts) return outcome === "broken" ? "medium" : "neutral";
  if (good) return "success";
  return tones[outcome] === "success" ? "high" : tones[outcome];
}

export function RunSummary({ run }: { run: ProtectionTestRun }) {
  if (run.state === "running")
    return (
      <Badge tone="verified" live>
        Running
      </Badge>
    );
  return (
    <span className="flex flex-wrap items-center gap-1.5">
      {run.state === "ended" ? <Badge tone="medium">Ended early</Badge> : null}
      {run.state === "broken" ? <Badge tone="medium">Did not finish</Badge> : null}
      {run.bad ? <Badge tone="critical">{run.bad} to look at</Badge> : null}
      {run.good ? <Badge tone="success">{run.good} good</Badge> : null}
      {run.not_run ? <Badge tone="neutral">{run.not_run} not run</Badge> : null}
    </span>
  );
}
