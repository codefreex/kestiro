import { StatusPill } from "@kestiro/ui";
import type { Job, JobRun, JobState, Schedule, Trigger } from "./api";

/** Customer words for scheduled jobs. */

export const stateWords: Record<JobState, string> = {
  paused: "Paused",
  active: "Active",
  stopped_by_kill_switch: "Stopped by Stop agents",
  over_budget: "Budget used up",
};

export function JobStatePill({ job }: { job: Pick<Job, "state" | "running"> }) {
  if (job.running) return <StatusPill status="running">Running</StatusPill>;
  const s = job.state;
  const status = s === "active" ? "live" : s === "stopped_by_kill_switch" ? "stopped" : s === "over_budget" ? "waiting" : "idle";
  return <StatusPill status={status}>{stateWords[s]}</StatusPill>;
}

export const runStatusWords: Record<JobRun["status"], string> = {
  running: "Running",
  finished: "Finished",
  failed: "Failed",
  stopped: "Stopped",
  skipped_over_budget: "Skipped, budget used up",
};

export const causeWords: Record<JobRun["cause"], string> = {
  schedule: "On schedule",
  trigger: "Triggered",
  manual: "Run by hand",
};

const days = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

function hhmm(h: string, m: string) {
  return `${h.padStart(2, "0")}:${m.padStart(2, "0")}`;
}

/** A few common schedules in words; anything else shows the expression. */
export function scheduleWords(s?: Schedule): string {
  if (!s) return "No schedule";
  const tz = s.timezone && s.timezone !== "UTC" ? ` (${s.timezone})` : " UTC";
  const [min = "", hour = "", dom = "", mon = "", dow = ""] = s.cron.split(/\s+/);
  const plainTime = /^\d+$/.test(min) && /^\d+$/.test(hour);
  if (plainTime && dom === "*" && mon === "*") {
    if (dow === "*") return `Every day at ${hhmm(hour, min)}${tz}`;
    if (dow === "1-5" || dow.toLowerCase() === "mon-fri") return `Weekdays at ${hhmm(hour, min)}${tz}`;
    if (/^[0-6]$/.test(dow)) return `Every ${days[Number(dow)]} at ${hhmm(hour, min)}${tz}`;
  }
  const every = /^\*\/(\d+)$/.exec(min);
  if (every && hour === "*" && dom === "*" && mon === "*" && dow === "*") return `Every ${every[1]} minutes`;
  if (/^\d+$/.test(min) && hour === "*" && dom === "*" && mon === "*" && dow === "*") return `Every hour at :${min.padStart(2, "0")}`;
  return `${s.cron}${tz}`;
}

export function triggerWords(t: Trigger): string {
  switch (t.kind) {
    case "pull_request":
      return `Each new pull request in ${t.filter ?? "a repository"}`;
    case "finding_created":
      return t.filter ? `A new finding matching "${t.filter}"` : "A new finding";
    case "dependency_advisory":
      return "A new advisory for one of your packages";
    case "finding_due_soon":
      return "A finding close to its due date";
    case "advisory_exploited":
      return "One of your packages is used in attacks";
    case "guard_hold":
      return "Guard holds an action for an answer";
    case "incident_opened":
      return "An incident is opened";
    case "restore_failed":
      return "A recovery check fails";
  }
}

export function whenWords(job: Pick<Job, "schedule" | "triggers">): string {
  const parts = [job.schedule ? scheduleWords(job.schedule) : null, ...job.triggers.map(triggerWords)].filter(Boolean);
  return parts.length ? parts.join(" · ") : "Only when you run it";
}
