import { proofDescriptions } from "@kestiro/ui";
import type { CoverageState, FindingStatus, ProofLabel, Severity } from "../api/types";

/**
 * Customer-facing words for API values (docs/analysis/prd-gap-analysis.md section 7).
 * Use these instead of printing enum values.
 */
export const proofWords: Record<ProofLabel, { label: string; long: string; description: string }> = {
  verified: { label: "Confirmed", long: "Confirmed (proof attached)", description: proofDescriptions.verified },
  likely: { label: "Likely", long: "Likely", description: proofDescriptions.likely },
  lead: { label: "Unconfirmed", long: "Unconfirmed", description: proofDescriptions.lead },
};

export const findingStatusWords: Record<FindingStatus, string> = {
  open: "Open",
  fixing: "Being fixed",
  fixed: "Fixed",
  accepted: "Risk accepted",
  not_reproduced: "Not reproduced",
};

export const severityWords: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export const coverageWords: Record<CoverageState, string> = {
  protected: "Protected",
  can_act: "Kestiro can act",
  monitored: "Monitored only",
  not_covered: "Not covered",
};

/** "KST-12 · SQL injection in /orders" style label for a finding. */
export function findingLabel(id: string, title: string): string {
  return `${id} · ${title}`;
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;
}

/* ---------------------------------------------------------------- find and fix (findings, fixes, scans, reports, assets, incidents) */

export const findingKindWords: Record<import("../api/types").FindingKind, string> = {
  code: "Code",
  secrets: "Secrets",
  deps: "Dependencies",
  config: "Configuration",
  ci: "CI pipelines",
  ai: "AI and prompts",
  mcp: "MCP servers",
};

/** Scan kinds share the finding kinds' names, with one line on what each reads. */
export const scanKindWords: Record<import("../api/types").ScanKind, { label: string; description: string }> = {
  code: { label: "Code", description: "Injection, access checks and unsafe calls in your source." },
  secrets: { label: "Secrets", description: "Keys and passwords in files and git history." },
  deps: { label: "Dependencies", description: "Packages with known vulnerabilities or bad licenses." },
  config: { label: "Configuration", description: "Infrastructure files, containers and cloud settings." },
  ci: { label: "CI pipelines", description: "Workflow files that leak secrets or run untrusted code." },
  ai: { label: "AI and prompts", description: "Prompt injection, model output used unsafely, agent tools." },
  mcp: { label: "MCP servers", description: "MCP server configs and the tools they expose." },
};

export const fixStatusWords: Record<import("../api/types").FixStatus, string> = {
  queued: "Queued",
  generating: "Writing candidates",
  testing: "Running tests",
  ready: "Ready to review",
  waiting_for_approval: "Waiting for approval",
  pr_opened: "Pull request open",
  merged: "Merged",
  closed: "Closed without merging",
  undone: "Undone",
  failed: "Failed",
  cancelled: "Canceled",
};

export const proofAfterWords: Record<NonNullable<import("../api/types").FixCandidate["proof_after"]>, string> = {
  blocked: "Proof now fails: the attack is blocked",
  still_reproduces: "Proof still reproduces",
  inconclusive: "Proof replay was inconclusive",
  not_run: "Proof not replayed yet",
};

export const scanStatusWords: Record<import("../api/types").ScanStatus, string> = {
  queued: "Queued",
  running: "Running",
  done: "Done",
  partial: "Stopped early",
  failed: "Failed",
  cancelled: "Canceled",
};

export const scanStopWords: Record<NonNullable<import("../api/types").Scan["stop_reason"]>, string> = {
  budget: "it reached its budget",
  time: "it reached its time limit",
  cancelled: "someone canceled it",
  error: "an error stopped it",
};

export const assetKindWords: Record<import("../api/types").AssetKind, string> = {
  domain: "Domain",
  host: "Host",
  url: "URL",
  cloud_account: "Cloud account",
  db: "Database",
  store: "Online store",
  agent: "Agent",
};

export const assetStatusWords: Record<import("../api/types").AssetStatus, string> = {
  verified: "Verified",
  unverified: "Not verified",
  expired: "Proof expired",
  other_machine: "Verified on another machine",
};

export const reportKindWords: Record<import("../api/types").GenerateReportRequest["kind"], { label: string; description: string }> = {
  findings: { label: "Findings", description: "Every finding that matches, with proof status and location." },
  executive: { label: "Summary for leaders", description: "One page: what is open, what was fixed, what needs a decision." },
  evidence_pack: { label: "Evidence pack", description: "Signed evidence files and the proof behind each confirmed finding." },
  guard_sessions: { label: "Agent sessions", description: "Guard decisions for agent sessions, with the check that the record was not changed." },
  recovery: { label: "Recovery", description: "What was restored, what was kept and the checks after." },
  incident: { label: "Incident", description: "Timeline, impact and notification deadlines of one incident." },
};

export const reportFormatWords: Record<import("../api/types").GenerateReportRequest["format"], { label: string; description: string }> = {
  md: { label: "Markdown", description: "Plain text for pull requests, wikis and tickets." },
  html: { label: "HTML", description: "A page to open in a browser or print." },

  json: { label: "JSON", description: "Every field, for scripts and other tools." },
  sarif: { label: "SARIF", description: "The standard format code scanning tools import (GitHub, GitLab, IDEs)." },
  csv: { label: "CSV", description: "One row per finding, for spreadsheets." },
  pdf: { label: "PDF", description: "A printable document." },
  docx: { label: "DOCX", description: "A Word document." },
  zip: { label: "ZIP", description: "Several files in one archive." },
};

export const incidentStatusWords: Record<import("../api/types").IncidentStatus, string> = {
  open: "Open",
  contained: "Contained",
  recovered: "Recovered",
  closed: "Closed",
};

export const deadlineStatusWords: Record<import("../api/types").Deadline["status"], string> = {
  running: "Clock running",
  drafted: "Draft ready",
  filed: "Filed",
  missed: "Missed",
  not_required: "Not required",
};

export const controlHealthWords: Record<import("../api/types").Control["health"], string> = {
  healthy: "Healthy",
  degraded: "Degraded",
  offline: "Offline",
  unknown: "Not checked yet",
};

/** How proofs are kept away from your system, by how Kestiro isolates them (Status `sandbox.kind`). */
export const isolationWords: Record<"microvm" | "separate_kernel" | "container" | "process", string> = {
  microvm: "In a separate virtual machine, away from your system",
  separate_kernel: "In a container with a system kernel of its own, away from your system",
  container: "In a container, away from your system",
  process: "As a separate process only, with less isolation",
};
