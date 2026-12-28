/**
 * Types of docs/api/fragments/missions.openapi.yaml (threads and retrieval). Kept in this feature
 * folder so the main contract's types (src/api/types.ts) stay untouched.
 */
import type { Problem } from "../../../api/types";

export type MissionStatus = "queued" | "running" | "waiting_for_approval" | "finished" | "failed" | "stopped";
export type AutomationLevel = 0 | 1 | 2 | 3 | 4;
export type ProofLabel = "verified" | "likely" | "lead";
export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface MissionSpending {
  usd: number;
  input_tokens?: number;
  output_tokens?: number;
  turns: number;
  tool_calls: number;
}

export interface MissionBudget {
  max_usd?: number;
  max_turns?: number;
  max_tool_calls?: number;
  max_duration_s?: number;
}

/** The findings a thread saved, by proof label (findings it only referenced are not counted). */
export interface FindingCounts {
  verified: number;
  likely: number;
  lead: number;
}

export interface Mission {
  id: string;
  title: string;
  status: MissionStatus;
  project_id: string;
  max_level: AutomationLevel;
  trigger?: { kind?: string; source_id?: string; actor?: string };
  model?: string;
  /** Where the thread runs. Older threads without it ran on this computer. */
  runs_on?: RunsOn;
  spending: MissionSpending;
  budget: MissionBudget;
  finding_counts: FindingCounts;
  created_at: string;
  started_at?: string;
  finished_at?: string;
  error?: Problem;
}

export interface PlanStep {
  no: number;
  text: string;
  /** not_allowed, failed and stopped: the step's latest action was refused, broke or was cut short. */
  state: "pending" | "active" | "done" | "skipped" | "not_allowed" | "failed" | "stopped";
  /** The actions taken while this step was active. */
  tool_call_ids?: string[];
}

export interface Citation {
  citation_id: string;
  kind: "code" | "finding" | "document" | "tool_output";
  label: string;
  path?: string;
  line_start?: number;
  line_end?: number;
  subject_kind?: "finding";
  subject_id?: string;
  snippet?: string;
  suspicious?: boolean;
}

export interface MissionTurn {
  no: number;
  role: "person" | "kestiro";
  text: string;
  steer?: boolean;
  citations?: Citation[];
  usd: number;
  input_tokens?: number;
  output_tokens?: number;
  context_used_pct: number;
  model?: string;
  state?: "queued" | "streaming" | "done" | "stopped" | "failed";
  created_at: string;
  finished_at?: string;
}

export interface MissionSpan {
  id: string;
  kind: "model" | "tool" | "approval";
  label: string;
  turn_no?: number;
  state: string;
  started_at: string;
  finished_at?: string;
  duration_ms: number;
  usd?: number;
  tokens?: number;
}

export interface MissionFinding {
  id: string;
  title: string;
  severity: Severity;
  label: ProofLabel;
  status?: string;
  /** saved: this thread stored it. referenced: it only looked at or worked on a finding that already existed. */
  relation?: "saved" | "referenced";
}

export type GuardDecision = "allowed" | "denied" | "approved" | "denied_by_person" | "timed_out" | "waiting" | "quarantined" | "stopped";

export interface ToolCall {
  id: string;
  turn_no: number;
  tool: string;
  summary?: string;
  state: "waiting_for_approval" | "running" | "done" | "denied" | "failed" | "stopped";
  level?: AutomationLevel;
  outcome?: "execute" | "execute_notify" | "needs_approval" | "suggest_only" | "observe_only" | "refused";
  guard_decision?: GuardDecision;
  rule?: string;
  reasons?: string[];
  approval_id?: string;
  approval_expires_at?: string;
  args?: Record<string, unknown>;
  output?: string;
  error?: string;
  started_at: string;
  finished_at?: string;
  duration_ms: number;
}

export interface MissionDetail extends Mission {
  prompt: string;
  scope: { project_id: string; paths?: string[]; asset_ids?: string[]; environment?: "lab" | "staging" | "production" };
  guard_policy: { id: string; version?: number };
  /** Extensions and connectors attached to the thread ("connector:github"). */
  extensions?: { id: string; version?: string; tools?: string[] }[];
  plan: PlanStep[];
  turns: MissionTurn[];
  findings: MissionFinding[];
  spans: MissionSpan[];
  context_window: number;
  last_seq: number;
}

export type MissionEventKind =
  | "thread.started"
  | "status.changed"
  | "plan.updated"
  | "turn.started"
  | "text.delta"
  | "turn.finished"
  | "tool_call.started"
  | "tool_call.finished"
  | "approval.requested"
  | "approval.decided"
  | "finding.recorded"
  | "source.flagged"
  | "span.finished"
  | "budget.alert"
  | "thread.finished";

export interface MissionEvent {
  seq: number;
  kind: MissionEventKind;
  at: string;
  turn_no?: number;
  text?: string;
  offset?: number;
  plan?: PlanStep[];
  tool_call?: ToolCall;
  approval_id?: string;
  finding?: MissionFinding;
  citation?: Citation;
  status?: MissionStatus;
  spending?: MissionSpending;
  span?: MissionSpan;
  turn?: MissionTurn;
  context_used_pct?: number;
  /** thread.finished: why it failed or stopped. */
  error?: Problem;
}

export interface Page<T> {
  items: T[];
  next_cursor: string | null;
  total?: number;
}

export interface StartMissionRequest {
  prompt: string;
  scope: { project_id: string; paths?: string[]; environment?: "lab" | "staging" | "production" };
  max_level?: AutomationLevel;
  budget?: MissionBudget;
  model?: string;
  runs_on?: RunsOn;
  extensions?: { id: string; version?: string }[];
  /** Files, findings and skills picked in the composer; the server adds them to the message. */
  context?: ThreadContextItem[];
}

/** Something picked in the composer's @ menu, sent with a message (missions fragment, ThreadContextItem). */
export interface ThreadContextItem {
  kind: "file" | "finding" | "skill";
  /** The file's path from the project root, the finding's id (KST-12) or uid, or the skill's id. */
  ref: string;
}

/** GET /projects/{id}/files (code map fragment): files whose path matches a search, best first. Paths only. */
export interface ProjectFiles {
  items: ProjectFile[];
  total: number;
  inventory: "complete" | "unavailable";
}

export interface ProjectFile {
  path: string;
  lang?: string;
  test?: boolean;
}

/** GET /connectors (automation fragment): services Kestiro can connect to. Tokens are never returned. */
export interface Connector {
  id: string;
  name: string;
  category: string;
  connected: boolean;
  /** A thread can call its tools (the automation session's connectors.Tools). */
  callable?: boolean;
  icon?: string;
  account?: string;
}

/** How a connector is attached to a thread (an extension ref). */
export const connectorRef = (id: string) => `connector:${id}`;
export const connectorOf = (ref: string) => (ref.startsWith("connector:") ? ref.slice("connector:".length) : null);

/** Where a thread runs (ADR 0003 R9). */
export type RunsOn = "this_computer" | "kestiro_cloud" | "repository";

/** GET /threads/locations: each place, whether it can take threads, and where code goes. */
export interface RunLocation {
  id: RunsOn;
  label: string;
  available: boolean;
  reason?: string;
  /** The page in Kestiro Cloud where threads there are started. */
  url?: string;
  code_goes: string;
  result: string;
  organization?: string;
  repository?: { url: string; name: string; branch?: string };
}
