import * as React from "react";
import { Link } from "react-router";
import { useToast } from "@kestiro/ui";
import { CheckCircle2, CircleAlert, CircleDashed, CircleHelp, Eye, LoaderCircle, TriangleAlert } from "lucide-react";
import { describeError } from "../../api";
import type { CheckKind, RecoveryCheck } from "./types";

export const kindWords: Record<CheckKind, { tab: string; title: string; one: string; about: string; add: string; empty: string; why: string; command: string }> = {
  backup: {
    tab: "backups",
    title: "Backups",
    one: "backup",
    about: "Kestiro checks that backups are recent, complete and out of reach of an attacker, and restores one to a throwaway place to see that it works.",
    add: "Add a backup",
    empty: "No backups are checked",
    why: "Say where your backups are. Kestiro restores one and measures how long it takes, so you know your real recovery time before you need it.",
    command: "kestiro backups add --help",
  },
  watch: {
    tab: "warnings",
    title: "Early warnings",
    one: "early warning",
    about: "Kestiro watches folders and file storage for files that are encrypted or deleted in bulk. It keeps the state from before and asks you whether to cut the computer off.",
    add: "Watch a place",
    empty: "Nothing is watched",
    why: "Choose a folder or file storage with important files. When many files are encrypted or deleted at once, Kestiro warns you within seconds and can put them back.",
    command: "kestiro early-warning add --help",
  },
  compare: {
    tab: "payments",
    title: "Payments and orders",
    one: "comparison",
    about: "Kestiro compares Stripe, your shop and your database, and explains every payment, refund or order that does not match. It never moves money.",
    add: "Compare payments",
    empty: "Nothing is compared",
    why: "Choose at least two of Stripe, a shop and a database. Kestiro finds payments without an order, orders without a payment, double payments and lost refunds.",
    command: "kestiro reconcile add --help",
  },
  jobs: {
    tab: "jobs",
    title: "Unfinished jobs",
    one: "job check",
    about: "Kestiro finds work that stopped halfway: agent sessions that broke off, and rows in your database that never reached the last step.",
    add: "Look for unfinished jobs",
    empty: "No jobs are looked at",
    why: "Look at agent sessions, or say which steps a job in your database has. For each one that stopped, finish it or take it back.",
    command: "kestiro jobs add --help",
  },
  health: {
    tab: "data",
    title: "Data health",
    one: "data check",
    about: "Kestiro looks for data that contradicts itself: rows that point to nothing, totals that do not add up, duplicates and impossible dates. It only reads.",
    add: "Check a database",
    empty: "No database is checked",
    why: "Choose a recorded database. Kestiro finds damage that a failed import, a bug or an agent left behind.",
    command: "kestiro data-health add --help",
  },
};

/** How long something took, in words that match the terminal. */
export function took(ms: number): string {
  if (ms < 1000) return "under a second";
  if (ms < 90_000) return `${Math.round(ms / 1000)} seconds`;
  if (ms < 90 * 60_000) return `${(ms / 60_000).toFixed(1)} minutes`;
  return `${(ms / 3_600_000).toFixed(1)} hours`;
}

export function everyWords(minutes: number): string {
  if (!minutes) return "Only by hand";
  if (minutes % 1440 === 0) return minutes === 1440 ? "Every day" : `Every ${minutes / 1440} days`;
  if (minutes % 60 === 0) return minutes === 60 ? "Every hour" : `Every ${minutes / 60} hours`;
  return `Every ${minutes} minutes`;
}

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${units[i]}`;
}

export function failure(run: { result: unknown; summary: string }): string {
  const e = (run.result as { error?: string } | null)?.error;
  return e || run.summary;
}

/** How a check is doing, as an icon with words. */
export function CheckState({ check: c }: { check: RecoveryCheck }) {
  const icon = "size-3.5 shrink-0";
  let w: [React.ReactNode, string];
  if (c.running && c.kind !== "watch") w = [<LoaderCircle key="i" aria-hidden className={`${icon} animate-spin text-link motion-reduce:animate-none`} />, "Checking now"];
  else if (c.last_run?.status === "attention" && c.kind === "watch") w = [<CircleAlert key="i" aria-hidden className={`${icon} text-critical`} />, "Needs you now"];
  else if (c.kind === "watch" && c.problem) w = [<CircleAlert key="i" aria-hidden className={`${icon} text-critical`} />, "Cannot look"];
  else if (c.kind === "watch") w = c.looked_at ? [<Eye key="i" aria-hidden className={`${icon} text-success`} />, "Watching"] : [<CircleDashed key="i" aria-hidden className={`${icon} text-text-2`} />, "Starting"];
  else if (!c.last_run) w = [<CircleDashed key="i" aria-hidden className={`${icon} text-text-2`} />, "Not checked yet"];
  else if (c.last_run.status === "failed") w = [<CircleAlert key="i" aria-hidden className={`${icon} text-critical`} />, "Check failed"];
  else if (c.last_run.status === "attention") w = [<TriangleAlert key="i" aria-hidden className={`${icon} text-medium`} />, "Needs attention"];
  else w = [<CheckCircle2 key="i" aria-hidden className={`${icon} text-success`} />, "All good"];
  return (
    <span className="inline-flex items-center gap-1.5 text-body-sm text-text">
      {w[0]}
      {w[1]}
    </span>
  );
}

export function QuestionIcon({ state }: { state: "good" | "bad" | "unknown" }) {
  const c = "mt-0.5 size-4 shrink-0";
  if (state === "good") return <CheckCircle2 aria-label="Good" role="img" className={`${c} text-success`} />;
  if (state === "bad") return <TriangleAlert aria-label="Not good" role="img" className={`${c} text-medium`} />;
  return <CircleHelp aria-label="Not known" role="img" className={`${c} text-text-2`} />;
}

const linkClass = "rounded-control text-link underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus";

export function TextLink({ to, children }: { to: string; children: React.ReactNode }) {
  return (
    <Link to={to} className={linkClass}>
      {children}
    </Link>
  );
}

/** Opens a page of another service, never with a way back to this one. */
export function OutsideLink({ href, children }: { href: string; children: React.ReactNode }) {
  if (!/^https?:\/\//.test(href)) return null;
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" className={linkClass}>
      {children}
    </a>
  );
}

export function FindingLink({ uid, id }: { uid?: string; id?: string }) {
  if (!uid) return null;
  return <TextLink to={`/findings/${encodeURIComponent(uid)}`}>Finding {id || uid}</TextLink>;
}

export function Notes({ title, items }: { title: string; items: string[] | null | undefined }) {
  if (!items?.length) return null;
  return (
    <div className="flex flex-col gap-1">
      <h3 className="text-label text-text-2">{title}</h3>
      <ul className="flex list-disc flex-col gap-1 pl-5 text-body-sm text-text">
        {items.map((x) => (
          <li key={x} className="break-words">
            {x}
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Runs an action and says in a toast when it did not work. */
export function useAct() {
  const toast = useToast();
  return async (what: string, fn: () => Promise<unknown>, done?: { title: string; description?: string }) => {
    try {
      const v = await fn();
      if (done) toast.show({ tone: "success", ...done });
      return v ?? true;
    } catch (e) {
      const d = describeError(e);
      toast.show({ tone: "error", title: what, description: d.detail ?? d.title });
      return undefined;
    }
  };
}
