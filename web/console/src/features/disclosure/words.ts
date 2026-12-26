import type { BadgeTone, Status } from "@kestiro/ui";
import type { DisclosureCopy, DisclosurePlatformId, DisclosureReport } from "./api";

export const platformNames: Record<DisclosurePlatformId, string> = {
  hackerone: "HackerOne",
  bugcrowd: "Bugcrowd",
  intigriti: "Intigriti",
  yeswehack: "YesWeHack",
  huntr: "huntr",
  immunefi: "Immunefi",
  hackenproof: "HackenProof",
  github: "GitHub maintainers",
  vendor: "Mail to the vendor",
};

/** "24 Dec 2026", for values that are a day and have no time. */
export function dayText(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
}

export const reportStateWords: Record<DisclosureReport["state"], { label: string; pill: Status }> = {
  review: { label: "Needs your review", pill: "waiting" },
  ready: { label: "Read, ready to send", pill: "waiting" },
  handed: { label: "Prepared, submit it yourself", pill: "waiting" },
  sent: { label: "Sent", pill: "running" },
  closed: { label: "Answered", pill: "done" },
  dropped: { label: "Put away", pill: "stopped" },
};

export const outcomeWords: Record<string, { label: string; tone: BadgeTone }> = {
  accepted: { label: "Accepted", tone: "success" },
  duplicate: { label: "Duplicate", tone: "neutral" },
  informative: { label: "Informative", tone: "neutral" },
  not_applicable: { label: "Not applicable", tone: "medium" },
  spam: { label: "Marked as spam", tone: "critical" },
};

export const copyStateWords: Record<DisclosureCopy["state"], { label: string; pill: Status }> = {
  fetching: { label: "Reading the project", pill: "running" },
  ready: { label: "Waiting to start", pill: "running" },
  scanning: { label: "Looking for flaws", pill: "running" },
  proving: { label: "Reproducing them", pill: "running" },
  fixing: { label: "Writing a fix", pill: "running" },
  done: { label: "Done", pill: "done" },
  stopped: { label: "Stopped", pill: "stopped" },
  not_allowed: { label: "Not allowed", pill: "stopped" },
  failed: { label: "Failed", pill: "failed" },
};

export const channelWords: Record<DisclosureReport["channel"], string> = {
  api: "Sent with your own account",
  advisory: "Sent as a private report on GitHub",
  email: "Sent as a mail",
  form: "You submit it on the programme page",
};

/** The log's kinds in plain words; anything new is shown as written. */
export const logWords: Record<string, string> = {
  refused: "Refused an attempt",
  mail_channel_set: "Chose the mail channel",
  cap_set: "Changed a daily limit",
  paused: "Paused",
  pause_lifted: "Ended a pause",
  programme_added: "Added a programme",
  programme_rules: "Wrote down the rules",
  programme_authorized: "Allowed testing",
  programme_changed: "The programme changed",
  programme_removed: "Removed a programme",
  programme_sync_failed: "Could not read the programme",
  target_allowed: "Checked an address: allowed",
  target_refused: "Checked an address: not allowed",
  research_started: "Started research",
  research_removed: "Removed a copy",
  live_test_requested: "Asked for a live test",
  live_test_started: "Started a live test",
  report_drafted: "Drafted the report",
  report_released: "A person released the report",
  report_send_failed: "Could not send the report",
  answer_read: "Read the answer",
  cve_released: "A person released the CVE request",
  cve_requested: "Asked for a CVE number",
  cve_request_failed: "Could not ask for a CVE number",
  fix_released: "A person released the fix",
  fix_offered: "Offered the fix",
  fix_offer_failed: "Could not offer the fix",
  page_released: "A person published the page",
};

export const answerWords = { yes: "Yes", no: "No", unknown: "Not known" } as const;

export const scopeName = (scope: string) => (scope === "all" || !scope ? "Everything" : (platformNames[scope as DisclosurePlatformId] ?? scope));

export const logText = (kind: string) => logWords[kind] ?? kind.replace(/[_.]/g, " ").replace(/^./, (c) => c.toUpperCase());

/** "8 of 10 accepted", or why there is no rate yet. */
export function acceptedText(a: { counted: number; accepted: number; enough: boolean }): string {
  if (a.counted === 0) return "No answers in the last 30 days";
  return `${a.accepted} of ${a.counted} accepted${a.enough ? "" : ", too few to judge"}`;
}

export function daysLeft(iso: string, now = Date.now()): string {
  const d = Math.ceil((new Date(iso).getTime() - now) / 86_400_000);
  if (d > 1) return `${d} days left`;
  if (d === 1) return "1 day left";
  if (d === 0) return "Due today";
  return `${-d} ${d === -1 ? "day" : "days"} over`;
}

export function minutes(seconds: number): string {
  if (seconds < 60) return `${seconds} s`;
  return `${Math.floor(seconds / 60)} min ${seconds % 60} s`;
}
