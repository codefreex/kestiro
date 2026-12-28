// Types for the Kestiro local API, written by hand from docs/api/local-api.openapi.yaml.
// One file on purpose: when the contract changes, change it here and in the YAML together.
// Names match the schema names; fields are snake_case as on the wire.

/* ------------------------------------------------------------------ common */

export type ISODate = string;

export interface Problem {
  type?: string;
  title: string;
  status: number;
  detail?: string;
  instance?: string;
  code?: string;
  request_id?: string;
  /** With code "device_confirmation": the request to confirm on the person's device. */
  approval_id?: string;
  errors?: { field: string; message: string }[];
}

export interface PageMeta {
  next_cursor: string | null;
  total?: number;
}

export interface Page<T> extends PageMeta {
  items: T[];
}

export interface ListParams {
  cursor?: string;
  limit?: number;
}

export type ActorKind = "agent" | "human" | "kestiro" | "system" | "unknown";

export interface Actor {
  kind: ActorKind;
  id?: string;
  name: string;
}

export type SubjectType =
  | "finding"
  | "fix"
  | "scan"
  | "agent"
  | "guard_session"
  | "approval"
  | "recovery"
  | "asset"
  | "report"
  | "incident"
  | "policy"
  | "playbook"
  | "control"
  | "project"
  | "disclosure_report";

export interface SubjectRef {
  type: SubjectType;
  id: string;
  label: string;
}

export interface Money {
  amount_minor: number;
  currency: string;
}

export type Environment = "lab" | "staging" | "production";

/** 0 Watch only, 1 Suggest, 2 Ask first, 3 Act and tell me, 4 Fully automatic. See lib/automation.ts. */
export type AutomationLevel = 0 | 1 | 2 | 3 | 4;

export interface Job {
  id: string;
  kind: "verify_finding" | "simulate_playbook" | "scan" | "fix" | "report" | "recovery" | "deploy_check";
  status: "queued" | "running" | "done" | "failed" | "cancelled";
  progress_pct?: number;
  subject?: SubjectRef;
  created_at: ISODate;
  started_at?: ISODate;
  finished_at?: ISODate;
  error?: Problem;
}

/* ------------------------------------------------------------------ status */

export type EngineId =
  | "scan"
  | "verify"
  | "fix"
  | "guard"
  | "recovery"
  | "runtime"
  | "assets"
  | "evidence"
  | "reports"
  | "coverage"
  | "incidents";

export interface EngineStatus {
  id: EngineId;
  available: boolean;
  reason?: string;
}

export interface Status {
  version: string;
  commit?: string;
  build_date?: string;
  api_version: "1";
  now: ISODate;
  project?: ProjectRef;
  engines: EngineStatus[];
  model: { connected: boolean; default?: string; provider?: string; reason?: string };
  sandbox: { available: boolean; kind?: "microvm" | "separate_kernel" | "container" | "process"; reason?: string };
  cloud: { linked: boolean; organization?: string };
  guard: { agents_guarded: number; agents_total: number; hooks_installed?: boolean };
  findings: { open_confirmed: number; open_critical_confirmed: number; open_total: number };
  approvals: { pending: number; next_expires_at?: ISODate };
  kill: KillState;
  automation: EnvironmentAutomation[];
  setup: { model_connected: boolean; agent_hooks_installed: boolean; first_scan_done: boolean };
}

/* ------------------------------------------------------------------ projects and scans */

export interface ProjectRef {
  id: string;
  name: string;
}

export interface Project {
  id: string;
  name: string;
  path: string;
  repo_url?: string;
  default_branch?: string;
  protected_branches?: string[];
  environment?: Environment;
  created_at: ISODate;
  last_scan?: Scan;
}

export type ScanKind = "code" | "secrets" | "deps" | "config" | "ci" | "ai" | "mcp";
export type ScanStatus = "queued" | "running" | "done" | "partial" | "failed" | "cancelled";

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface StartScanRequest {
  kinds?: ScanKind[];
  budget_usd?: number;
  diff_base?: string;
  /** A named set of scan settings; it then decides the kinds. */
  profile?: string;
  /** Reproduce the critical and high findings after the scan. Left out means yes. */
  verify?: boolean;
}

export interface Scan {
  id: string;
  project_id: string;
  commit?: string;
  kinds: ScanKind[];
  status: ScanStatus;
  progress_pct?: number;
  coverage_pct?: number;
  budget_usd?: number;
  spent_usd?: number;
  counts?: SeverityCounts;
  stop_reason?: "budget" | "time" | "cancelled" | "error";
  files_total?: number;
  files_done?: number;
  /** Progress per scan kind, in the order they run. */
  steps?: ScanStep[];
  verification?: ScanVerification;
  created_at: ISODate;
  started_at?: ISODate;
  finished_at?: ISODate;
}

export interface ScanFinding {
  id: string;
  uid: string;
}

/** Reproducing a scan's critical and high findings: the step after its checks. */
export interface ScanVerification {
  status: "waiting" | "running" | "done" | "stopped";
  total: number;
  done: number;
  confirmed: number;
  current?: ScanFinding;
  left?: ScanFinding[];
  live_check?: ScanFinding[];
  stop_reason?: "budget" | "time" | "limit" | "interrupted" | "no_isolation" | "no_model" | "errors" | "stop_agents";
  detail?: string;
}

export interface ScanStep {
  kind: ScanKind;
  status: "queued" | "running" | "done" | "skipped" | "failed";
  progress_pct?: number;
  findings?: number;
  spent_usd?: number;
  reason?: string;
}

/** POST /projects/{id}/scans/plan: changes nothing, makes no model calls. */
export interface ScanPlan {
  project_id: string;
  model?: string;
  /** False when the model's price is unknown; the estimates are then absent. */
  price_known: boolean;
  files_total: number;
  kinds: { kind: ScanKind; files: number; uses_model: boolean; estimated_usd?: number; note?: string }[];
  estimated_usd_low?: number;
  estimated_usd_high?: number;
  budget_usd?: number;
  within_budget: boolean;
  day_remaining_usd?: number;
  month_remaining_usd?: number;
  /** The plan of the chosen scan profile. */
  profile?: ScanProfilePlan;
}

/** What a scan profile makes a scan do: the same on the command line, in CI and here. */
export interface ScanProfilePlan {
  profile: string;
  source: "built-in" | "project";
  file?: string;
  digest?: string;
  depth: "quick" | "standard" | "deep";
  steps: { check: string; name: string }[];
  model_review: boolean;
  review_files?: number;
  history_commits?: number;
  prove: boolean;
  budget_usd?: number;
  exclude?: string[];
  instructions?: string;
}

/* ------------------------------------------------------------------ findings */

export type Severity = "critical" | "high" | "medium" | "low" | "info";
/** Shown as Confirmed (proof attached), Likely, Unconfirmed. See lib/words.ts. */
export type ProofLabel = "verified" | "likely" | "lead";
export type FindingStatus = "open" | "fixing" | "fixed" | "accepted" | "not_reproduced";
export type FindingKind = "code" | "secrets" | "deps" | "config" | "ci" | "ai" | "mcp";

export interface Location {
  file: string;
  start_line: number;
  end_line?: number;
  snippet?: string;
}

export interface ContextFactors {
  reachable: boolean;
  internet_exposed: boolean;
  handles_money_or_personal_data: boolean;
}

export interface FindingSummary {
  uid: string;
  /** Display id, KST-12. */
  id: string;
  seq: number;
  project_id: string;
  kind: FindingKind;
  rule_id: string;
  cwe?: string;
  title: string;
  severity: Severity;
  label: ProofLabel;
  /** Untrusted input was followed to the line. The label does not say so. */
  traced?: boolean;
  status: FindingStatus;
  confidence: number;
  context_score: number;
  location: Location;
  source?: string;
  first_seen: ISODate;
  last_seen: ISODate;
  updated_at: ISODate;
  /** The person looking after it (name or email); absent when nobody is. */
  assignee?: string;
}

export interface FindingPage extends Page<FindingSummary> {
  counts?: {
    by_severity?: SeverityCounts;
    by_label?: { verified?: number; likely?: number; lead?: number };
  };
}

export interface FindingFilters extends ListParams {
  project?: string;
  status?: FindingStatus[];
  label?: ProofLabel[];
  severity?: Severity[];
  kind?: FindingKind[];
  q?: string;
  file?: string;
  /** A name or email; "me" is the person using this console, "none" is nobody. */
  assignee?: string;
  sort?: "priority" | "severity" | "newest" | "oldest" | "file";
}

export interface DataFlowStep {
  index: number;
  role?: "source" | "step" | "sink";
  location: Location;
  symbol?: string;
  note?: string;
}

export interface Proof {
  id: string;
  kind: "test" | "exploit" | "request" | "trace";
  result: "reproduced" | "not_reproduced" | "inconclusive";
  summary?: string;
  sandbox_run_id?: string;
  steps?: { title: string; request?: string; response?: string; output?: string }[];
  after_fix?: { fix_id?: string; result?: "blocked" | "still_reproduces" | "inconclusive"; ran_at?: ISODate };
  ran_at: ISODate;
}

export interface Acceptance {
  reason: string;
  approver: string;
  expires_at: ISODate;
  accepted_at: ISODate;
  accepted_by?: string;
}

export interface FindingEvent {
  id: number;
  at: ISODate;
  actor: string;
  /** assignee: from/to are people (empty is nobody). impact: to is "edited" or "cleared". */
  kind: "created" | "imported" | "status" | "label" | "assignee" | "impact";
  from?: string;
  to?: string;
  reason?: string;
  approver?: string;
  expires_at?: ISODate;
  scan_id?: string;
}

export interface FindingDetail extends FindingSummary {
  description: string;
  remediation?: string;
  references?: string[];
  cvss_vector?: string;
  context: ContextFactors;
  /** The score of the flaw by itself, always with a CVSS 4.0 number. */
  cvss?: CVSS | null;
  /** The steps behind context_score; their effects add up to it. */
  score_parts?: ScorePart[];
  /** Worked out only from numbers the customer entered. */
  money_at_risk?: MoneyAtRisk;
  data_flow: DataFlowStep[];
  proof?: Proof | null;
  evidence_ref?: string;
  evidence?: EvidenceVerification | null;
  acceptance?: Acceptance | null;
  first_seen_scan?: string;
  last_seen_scan?: string;
  history: FindingEvent[];
  fixes: FixSummary[];
  /** What the flaw would cost the business, by a person or the reporting tool (business_impact_by). */
  owner_source?: string;
  owner_why?: string;
  business_impact?: string;
  business_impact_by?: string;
  business_impact_at?: ISODate;
  /** Other stored findings with the same flaw in this project, by file and line (at most 50). */
  occurrences: FindingOccurrence[];
  /** How many there are in all, also when the list is cut. */
  occurrences_total: number;
}

export interface CVSS {
  version: string;
  vector: string;
  score: number;
  rating: string;
  /** Worked out from the kind of flaw or from a published 3.x vector. */
  estimated?: boolean;
  published?: CVSS;
}

export interface ScorePart {
  name: string;
  effect: number;
  detail: string;
  /** False for a fact that does not hold and so adds nothing. */
  holds: boolean;
}

export interface MoneyAtRisk {
  amount: number;
  currency: string;
  how: string;
  serious: boolean;
}

/** Another place the same flaw was found (same rule class, or a linked variant). */
export interface FindingOccurrence {
  uid: string;
  id: string;
  title: string;
  severity: Severity;
  label: ProofLabel;
  status: FindingStatus;
  location: Location;
  assignee?: string;
}

/** PATCH /findings/{id}: at least one of status, assignee and business_impact. */
export interface UpdateFindingRequest {
  status?: "open" | "accepted" | "not_reproduced" | "fixed";
  reason?: string;
  approver?: string;
  /** At most 90 days ahead (findings.MaxAcceptance). */
  expires_at?: ISODate;
  /** A name or email; "" gives it to nobody; "me" is the person using this console. Not for bulk changes. */
  assignee?: string;
  /** Replaces the business impact note; "" clears it. */
  business_impact?: string;
}

/** POST /findings/bulk */
export interface BulkStatusRequest extends UpdateFindingRequest {
  /** Required here: a bulk change always changes the status. */
  status: NonNullable<UpdateFindingRequest["status"]>;
  ids: string[];
}

export interface BulkStatusResult {
  updated: number;
  failed: number;
  results: { uid: string; id?: string; ok: boolean; previous_status?: FindingStatus; status?: FindingStatus; error?: Problem }[];
  /** Valid for 60 seconds; null when nothing changed and in undo responses. */
  undo_token?: string | null;
  undo_expires_at?: ISODate;
}

export type FindingSort = NonNullable<FindingFilters["sort"]>;

export interface SavedView {
  id: string;
  name: string;
  /** The filter query as typed: "severity:critical proof:confirmed status:open". */
  query: string;
  sort?: FindingSort;
  builtin: boolean;
  created_at?: ISODate;
}

export interface SavedViewInput {
  name: string;
  query: string;
  sort?: FindingSort;
}

/* ------------------------------------------------------------------ fixes */

export type FixStatus =
  | "queued"
  | "generating"
  | "testing"
  | "ready"
  | "waiting_for_approval"
  | "pr_opened"
  | "merged"
  | "closed"
  | "undone"
  | "failed"
  | "cancelled";

export interface TestSummary {
  status: "not_run" | "running" | "passed" | "failed" | "error";
  passed: number;
  failed: number;
  skipped: number;
}

export interface FixCandidate {
  no: number;
  rank: number;
  summary: string;
  verifier_score?: number;
  files_changed: number;
  lines_added?: number;
  lines_removed?: number;
  tests: TestSummary;
  proof_after?: "blocked" | "still_reproduces" | "inconclusive" | "not_run";
  /** How this candidate was shown to work. */
  shown_by?: FixShownBy;
  shown_text?: string;
  /** Why it cannot be used. */
  discarded?: string;
  breaking?: boolean;
  /** No model reviewed it, because none is connected. */
  unreviewed?: boolean;
  review?: FixReview;
  linters?: FixLinter[];
  file_checks?: FixFileCheck[];
  upgrade?: FixUpgrade;
}

export type FixShownBy = "failing_test" | "own_check" | "none";

export interface FixReview {
  model: string;
  score: number;
  approved: boolean;
  correctness?: string;
  security?: string;
  /** Why the reviewer did not approve. */
  objection?: string;
  /** What worked before the change and does not any more. */
  stops_working?: string[];
  side_effects?: string;
  notes?: string;
}

export interface FixLinter {
  tool: string;
  command: string;
  state: "passed" | "failed" | "not_installed";
  /** The project's formatter put the change into the project's style. */
  formatted?: boolean;
  new?: string[];
}

export interface FixFileCheck {
  tool: string;
  target: string;
  state: "passed" | "failed" | "skipped";
  detail?: string;
}

export interface FixUpgrade {
  ecosystem: string;
  manager?: string;
  name: string;
  from: string;
  to: string;
  direct: boolean;
  breaking: boolean;
  refresh?: string;
  moved?: { name: string; from?: string; to?: string }[];
  also_fixes?: string[];
  notes?: { source?: string; url?: string; releases?: { version: string; changes?: string[] }[]; breaking?: string[]; note?: string };
}

export interface PullCheck {
  name: string;
  state: "passed" | "failed" | "running" | "none";
  url?: string;
}

export interface PullChecks {
  state: "passed" | "failed" | "running" | "none";
  items: PullCheck[];
}

export interface PullRequest {
  url: string;
  number: number;
  state: "open" | "merged" | "closed";
  branch?: string;
  host?: string;
  host_name?: string;
  /** What the host calls it: pull request or merge request. */
  request_name?: string;
  repo?: string;
  base?: string;
  draft?: boolean;
  /** Why the host does not let it be merged. */
  blocked?: string;
  checks?: PullChecks;
  opened_at?: ISODate;
  checked_at?: ISODate;
}

/** What the last check after a deploy showed. */
export interface FixProduction {
  check_id: string;
  state: DeployState;
  text: string;
  environment?: string;
  at: ISODate;
}

export type FixOrigin = "person" | "advisory" | "package_watch" | "schedule" | "thread";

export interface FixSummary {
  id: string;
  finding_uid: string;
  finding_id: string;
  finding_title?: string;
  status: FixStatus;
  pr?: PullRequest | null;
  created_at: ISODate;
  updated_at?: ISODate;
  status_text?: string;
  origin?: FixOrigin;
  package?: string;
  shown_by?: FixShownBy;
  production?: FixProduction;
}

export interface FixStep {
  n: number;
  kind: string;
  title: string;
  state: "running" | "done" | "failed" | "skipped";
  candidate?: number;
  detail?: string;
  started_at: ISODate;
  ended_at?: ISODate;
  tests?: { passed: number; failed: number; skipped: number };
}

export interface FixMerge {
  state: string;
  text: string;
  conditions?: { key: string; text: string; ok: boolean; wait?: boolean; detail?: string }[];
  checked_at: ISODate;
  ready_at?: ISODate;
  head_commit?: string;
  by?: string;
}

export interface FixUndo {
  kind: string;
  by: string;
  at: ISODate;
  text: string;
  pr?: PullRequest;
}

export interface FixHistoryEntry {
  at: ISODate;
  actor: string;
  kind: string;
  text: string;
}

export interface Fix extends FixSummary {
  candidates: FixCandidate[];
  chosen_candidate?: number;
  approval_id?: string;
  spent_usd?: number;
  error?: Problem;
  title?: string;
  started_by?: string;
  root_cause?: string;
  branch?: string;
  /** On the code host already, without a pull request. */
  published_branch?: string;
  isolation?: string;
  test_command?: string;
  tests_before?: TestSummary;
  notes?: string[];
  steps?: FixStep[];
  merge?: FixMerge;
  undo?: FixUndo;
  history?: FixHistoryEntry[];
  actions?: ("open_pull_request" | "refresh" | "undo")[];
}

/** Where a pull request would go, before a person says yes. */
export interface FixProposal {
  host?: string;
  host_name: string;
  request: string;
  repo: string;
  web_url?: string;
  account?: string;
  branch: string;
  onto: string;
  title: string;
  draft: boolean;
  problem?: string;
  /** The connector to set up, when that is what is missing. */
  connect?: string;
}

export type MergeKind = "patch_upgrades" | "upgrades" | "settings" | "code";

export interface FixRuleValues {
  auto_merge: boolean;
  environment: "lab" | "staging" | "production";
  allow_production: boolean;
  kinds: MergeKind[];
  min_review: number;
  two_person: boolean;
  max_open_pull_requests: number;
}

/** What Kestiro may do with the fixes of a project by itself. */
export interface FixRules extends FixRuleValues {
  project_id: string;
  updated_at?: ISODate;
  updated_by?: string;
  text: string;
  lowest_review: number;
  pending?: FixRulesWaits;
  history: FixHistoryEntry[];
}

export interface FixRulesWaits extends FixRuleValues {
  text: string;
  approval_id: string;
  by: string;
  at: ISODate;
}

export interface FixRulesInput {
  auto_merge?: boolean;
  environment?: FixRuleValues["environment"];
  allow_production?: boolean;
  kinds?: MergeKind[];
  min_review?: number;
  two_person?: boolean;
  max_open_pull_requests?: number;
  confirmed?: boolean;
}

export type DeployState = "fixed" | "still_there" | "could_not_check";

export interface DeployCheck {
  id: string;
  project_id: string;
  finding_uid: string;
  finding_id: string;
  finding_title: string;
  fix_id?: string;
  method: string;
  target?: string;
  environment?: string;
  commit?: string;
  state: DeployState;
  label: string;
  detail: string;
  has_fix?: boolean;
  reopened?: boolean;
  finding_status: FindingStatus;
  requests?: number;
  proof?: string;
  proof_key?: string;
  by: string;
  at: ISODate;
}

export interface DeployCheckRequest {
  project_id: string;
  target?: string;
  environment?: string;
  i_own_this_production_system?: boolean;
  commit?: string;
  findings?: string[];
  at_most?: number;
}

export interface FixFilters extends ListParams {
  finding?: string;
  project?: string;
  status?: FixStatus;
}

export interface TestRun {
  status: TestSummary["status"];
  command?: string;
  passed: number;
  failed: number;
  skipped: number;
  duration_ms?: number;
  cases: {
    name: string;
    status: "passed" | "failed" | "skipped";
    /** The same test on the code before the change. */
    baseline_status?: "passed" | "failed" | "skipped" | "not_run";
    duration_ms?: number;
    message?: string;
  }[];
  /** The same command run on the code before the change. */
  baseline?: { status: TestSummary["status"]; passed: number; failed: number; skipped: number; duration_ms?: number } | null;
  log?: string;
}

/* ------------------------------------------------------------------ guard */

export type AgentStatus = "live" | "idle" | "stopped" | "offline";

export interface Agent {
  id: string;
  name: string;
  owner?: string;
  team?: string;
  kind: "mcp_client" | "sdk" | "coding_tool" | "browser";
  tool?: string;
  mode: "monitor" | "enforce";
  status: AgentStatus;
  guarded: boolean;
  environment?: Environment;
  policy_id?: string;
  policy_version?: number;
  hooks_installed?: boolean;
  last_seen_at?: ISODate;
  calls_24h?: number;
  blocked_24h?: number;
  cost_usd_24h?: number;
  stopped_by_kill?: boolean;
  created_at: ISODate;
}

export interface AgentFilters extends ListParams {
  status?: AgentStatus;
  q?: string;
}

export interface PolicySummary {
  id: string;
  scope: "global" | "team" | "agent";
  target?: string;
  version: number;
  mode: "monitor" | "enforce";
  effective_mode: "monitor" | "enforce";
  signed: boolean;
  signed_by?: string;
  rules?: number;
  updated_at: ISODate;
  updated_by?: string;
}

export interface Policy extends PolicySummary {
  yaml: string;
}

export interface PolicyLintIssue {
  severity: "error" | "warning";
  message: string;
  line?: number;
  column?: number;
  rule_id?: string;
}

export interface PolicyLintResult {
  valid: boolean;
  mode?: "monitor" | "enforce";
  rules?: number;
  issues: PolicyLintIssue[];
}

export type GuardDecision =
  | "allowed"
  | "denied"
  | "approved"
  | "denied_by_person"
  | "timed_out"
  | "waiting"
  | "quarantined"
  | "stopped";

export type DecisionCounts = Record<Exclude<GuardDecision, "waiting">, number>;

export interface GuardSession {
  id: string;
  agent_id: string;
  agent_name: string;
  started_at: ISODate;
  ended_at?: ISODate;
  calls: number;
  cost_usd: number;
  decisions: DecisionCounts;
  hash_head: string;
  changed_data?: boolean;
}

export interface GuardSessionFilters extends ListParams {
  agent?: string;
  since?: ISODate;
  until?: ISODate;
}

export interface ChainVerification {
  result: "valid" | "broken" | "inconclusive";
  checked_calls: number;
  head_hash: string;
  broken_at_seq?: number;
  reasons?: string[];
  checked_at?: ISODate;
}

export interface GuardSessionDetail extends GuardSession {
  chain: ChainVerification;
  policy_id?: string;
  policy_version?: number;
  evidence_ref?: string;
}

export interface GuardCall {
  seq: number;
  ts: ISODate;
  tool: string;
  args_redacted?: Record<string, unknown>;
  result_redacted?: Record<string, unknown>;
  decision: GuardDecision;
  rule_id?: string;
  reason?: string;
  approval_id?: string;
  latency_ms: number;
  cost_usd?: number;
  prev_hash: string;
  hash: string;
}

export interface ReplayResult {
  session_id: string;
  policy_version?: number;
  calls: number;
  summary: { would_allow: number; would_deny: number; would_hold: number };
  changed: { seq: number; tool: string; recorded: GuardDecision; replayed: "allowed" | "denied" | "waiting"; rule_id?: string }[];
}

/** GET /guard/sessions/{id}/steps: a recorded session, step by step. */
export interface SessionSteps {
  session_id: string;
  steps: SessionStep[];
  /** The AI answers were recorded, so the run can be repeated from the recording. */
  replayable: boolean;
  /** What could not be shown. */
  notes: string[];
}

export interface SessionStep {
  seq: number;
  ts: ISODate;
  kind: "action" | "answer";
  tool?: string;
  server?: string;
  model?: string;
  answer?: string;
  decision?: GuardDecision;
  rule_id?: string;
  reason?: string;
  approval_id?: string;
  args_redacted?: Record<string, unknown>;
  result_redacted?: Record<string, unknown>;
  latency_ms: number;
  cost_usd?: number;
  changes: SessionStepChange[];
}

export interface SessionStepChange {
  kind: "file" | "row" | "table" | "record";
  name: string;
  key?: string;
  action: "created" | "changed" | "deleted";
  before?: string;
  after?: string;
  line?: number;
  note?: string;
  source?: string;
}

/** POST /guard/sessions/{id}/repeat: the run again, from its recorded AI answers. */
export interface RepeatResult {
  thread_id: string;
  same: boolean;
  ai_answers: number;
  calls: RepeatCall[];
  recorded_calls: number;
  differences: RepeatDifference[];
}

export interface RepeatCall {
  tool: string;
  args?: Record<string, unknown>;
  decision: string;
  state: string;
}

export interface RepeatDifference {
  no: number;
  recorded?: RepeatCall;
  replayed?: RepeatCall;
}

export type KillScope = "global" | "team" | "agent";

export interface KillSwitchOn {
  scope: KillScope;
  target?: string;
  target_label?: string;
  engaged_at: ISODate;
  engaged_by: Actor;
  trigger?: "console" | "cli" | "slack" | "phone" | "api" | "budget" | "anomaly" | "loop";
  reason?: string;
  stopped_agents: number;
}

export interface KillState {
  global_engaged: boolean;
  switches: KillSwitchOn[];
  last_resume?: { scope?: KillScope; target?: string; resumed_at?: ISODate; resumed_by?: Actor; reason?: string };
}

export interface KillRequest {
  scope: KillScope;
  target?: string;
  hard?: boolean;
  reason?: string;
}

export interface KillResult {
  scope: KillScope;
  target?: string;
  stopped: number;
  ms: number;
  state: KillState;
}

export interface ResumeRequest {
  scope: KillScope;
  target?: string;
  reason: string;
  /** The request the person confirmed on their device. */
  approval_id?: string;
}

/** One past stop from the audit log (GET /guard/kill/history). */
export interface KillEvent {
  id: string;
  scope: KillScope;
  target?: string;
  target_label?: string;
  engaged_at: ISODate;
  engaged_by: Actor;
  trigger?: KillSwitchOn["trigger"];
  reason?: string;
  stopped_agents: number;
  ms?: number;
  resumed_at?: ISODate;
  resumed_by?: Actor;
  resume_reason?: string;
}

export interface KillHistoryFilters extends ListParams {
  scope?: KillScope;
}

export interface SetAgentModeRequest {
  mode: "monitor" | "enforce";
  reason: string;
}

export interface SignPolicyRequest {
  version: number;
  reason?: string;
}

/* ------------------------------------------------------------------ approvals */

export type ApprovalState = "pending" | "approved" | "denied" | "expired" | "cancelled";

export interface Approval {
  id: string;
  kind: "fix_merge" | "guard_call" | "recovery" | "response_action" | "level_raise" | "policy_change" | "disclosure";
  title: string;
  summary?: string;
  subject?: SubjectRef;
  requested_by: Actor;
  environment?: Environment;
  level?: AutomationLevel;
  tool_call?: { tool?: string; args_redacted?: Record<string, unknown> };
  policy_rule_id?: string;
  undo: string;
  /** What the title leaves out, in words, and all of it. */
  not_shown?: string;
  whole_action?: string;
  approvers?: string[];
  state: ApprovalState;
  decided_by?: Actor;
  decided_at?: ISODate;
  reason?: string;
  created_at: ISODate;
  expires_at: ISODate;
  /** "computer": the coding agent asks at its own computer when nobody answers here in time. */
  on_timeout: "deny" | "computer";
}

export interface DecideApprovalRequest {
  decision: "approve" | "deny";
  reason?: string;
  /** Comes with an approval that needs the person's device. */
  confirmation?: DeviceConfirmation;
}

/** The browser's signed answer, bytes as base64. */
export interface DeviceConfirmation {
  device_id: string;
  client_data: string;
  authenticator_data: string;
  signature: string;
}

/** Something a person confirms with (GET /confirm-devices). */
export interface ConfirmDevice {
  id: string;
  kind: "passkey" | "passphrase";
  label: string;
  added_at: ISODate;
  /** Later than now for a device added after a reset. */
  works_from?: ISODate;
}

export interface ConfirmDevices {
  items: ConfirmDevice[];
  /** Where the console can use a passkey: browsers refuse them on 127.0.0.1. */
  address: string;
}

export interface ConfirmDeviceStart {
  challenge: string;
  site_id: string;
  person_id: string;
  person: string;
  exclude: string[];
}

/** GET /approvals/{id}/confirmation: what the browser needs to confirm one request. */
export interface ApprovalConfirmation {
  approval_id: string;
  title: string;
  summary?: string;
  state: ApprovalState;
  needed: boolean;
  command: string;
  challenge: string;
  site_id: string;
  address: string;
  devices: ConfirmDevice[];
  expires_at: ISODate;
}

/* ------------------------------------------------------------------ recovery */

export interface CaptureSource {
  id: string;
  kind: "postgres" | "mysql" | "mariadb" | "sqlite" | "woocommerce" | "shopify" | "wordpress" | "stripe" | "files" | "storage";
  name: string;
  status: "capturing" | "paused" | "not_ready" | "error";
  checks: { name: string; ok: boolean; message?: string; fix_command?: string }[];
  retention_days: number;
  oldest_change_at?: ISODate;
  last_change_at?: ISODate;
  changes_24h?: number;
  /** How changes are recorded, in plain words, and why that way. */
  method?: string;
  method_note?: string;
  cleaned_at?: ISODate;
  next_cleanup_at?: ISODate;
}

export interface RecoverySession {
  session_id: string;
  agent_id?: string;
  agent_name: string;
  started_at: ISODate;
  ended_at?: ISODate;
  changes: number;
  sources: string[];
  tables?: string[];
  recovery_id?: string;
  /** Recovered already, possibly outside this console. */
  recovered?: boolean;
  /** What a recovered session changed after that, which no recovery has put back yet. */
  new_changes?: number;
}

export type RecoveryStatus =
  | "building"
  | "draft"
  | "waiting_for_approval"
  | "applying"
  | "applied"
  | "verified"
  | "undoing"
  | "undone"
  | "failed";

export type RecoveryAction = "restore" | "merge" | "conflict" | "delete" | "void" | "reinsert" | "keep";

export type RecoveryTotals = Record<Exclude<RecoveryAction, "keep">, number> & {
  /** Rows that stay as they are and that a person should look at. */
  keep?: number;
  /** Tables that come back. */
  tables?: number;
};

export interface Recovery {
  id: string;
  incident_id?: string;
  session_ids: string[];
  status: RecoveryStatus;
  plan_hash?: string;
  approval_id?: string;
  approved_by?: Actor;
  totals?: RecoveryTotals;
  created_at: ISODate;
  applied_at?: ISODate;
  verified_at?: ISODate;
  undone_at?: ISODate;
  failure_reasons?: string[];
  evidence_ref?: string;
  notes?: string[];
  /** Databases and stores where the recovery is finished. */
  recovered_in?: string[];
  /** It stopped partway and the rest can still be done under the same approval. */
  can_continue?: boolean;
}

export interface RecoveryOperation {
  seq: number;
  action: RecoveryAction;
  source: string;
  table: string;
  pk: Record<string, unknown>;
  fields_restored?: string[];
  human_edits_kept?: string[];
  before?: Record<string, unknown>;
  current?: Record<string, unknown>;
  target?: Record<string, unknown>;
  conflicts?: {
    field: string;
    original?: unknown;
    agent_value?: unknown;
    later_value?: unknown;
    later_actor?: Actor;
    default_keep?: "current" | "original";
  }[];
  note?: string;
  /** Nothing can be written until somebody decides about this row. */
  needs_choice?: boolean;
  /** The row is left alone, but can be set back on request. */
  can_go_back?: boolean;
}

/** A table that comes back before its rows are handled. */
export interface RecoveryTable {
  seq: number;
  source: string;
  table: string;
  action: string;
  title: string;
  cause: string;
  statement?: string;
  at: ISODate;
  steps: string[];
  kept?: string[];
  rows_back: number;
  note: string;
  needs_choice?: boolean;
  can_go_back?: boolean;
  chosen?: string;
}

/** Many rows that change in the same way, with a few of them as a sample. */
export interface RecoveryRowGroup {
  source: string;
  table: string;
  action: RecoveryAction;
  rows: number;
  fields: { field: string; rows: number }[];
  note: string;
  sample: RecoveryOperation[];
}

export interface RecoveryPreview {
  recovery_id: string;
  plan_hash: string;
  generated_at: ISODate;
  totals: RecoveryTotals;
  impact: { rows: number; customers: number; orders: number; money: (Money & { direction?: "refund" | "charge" })[] };
  money_tasks?: { amount: Money; customer?: string; order?: string; reason: string; link?: string }[];
  money_tasks_total?: number;
  /** Tables and rows somebody has to decide about before anything is written. */
  undecided?: number;
  tables?: RecoveryTable[];
  groups?: RecoveryRowGroup[];
  notes?: { source: string; text: string }[];
  operations: RecoveryOperation[];
  next_cursor: string | null;
}

export interface ApplyRecoveryRequest {
  plan_hash: string;
  /** field is empty for a choice about a whole row or table. */
  conflict_choices?: { seq: number; field: string; keep: "current" | "original" }[];
  /** Leave everything that cannot be put back as it is. */
  leave_blocked?: boolean;
}

export interface RecoveryCheckResult {
  result: "passed" | "failed";
  checks: { name: string; ok: boolean; detail?: string }[];
  checked_at: ISODate;
}

/* ------------------------------------------------------------------ events */

export type EventSourceKind =
  | "guard"
  | "scan"
  | "fix"
  | "approval"
  | "recovery"
  | "asset"
  | "sensor"
  | "sdk"
  | "proxy"
  | "log"
  | "uptime"
  | "system";

export interface RuntimeEvent {
  id: string;
  ts: ISODate;
  source: EventSourceKind;
  kind: string;
  severity?: Severity;
  actor_kind: ActorKind;
  actor_name?: string;
  agent_id?: string;
  title: string;
  summary?: string;
  subject?: SubjectRef;
  payload?: Record<string, unknown>;
}

export interface EventFilters extends ListParams {
  source?: EventSourceKind[];
  kind?: string;
  agent?: string;
  actor?: ActorKind;
  since?: ISODate;
}

/** Shown as "Temporary block rule" (internal name: virtual patch). */
export interface BlockRule {
  id: string;
  title: string;
  kind: "http" | "tool_call" | "sql" | "package";
  match: string;
  scope?: string;
  state: "active" | "expired" | "removed";
  finding?: SubjectRef;
  created_by: Actor;
  created_at: ISODate;
  expires_at?: ISODate;
  hits_24h?: number;
  last_hit_at?: ISODate;
  ended_at?: ISODate;
  ended_by?: Actor;
  end_reason?: string;
}

/* ------------------------------------------------------------------ assets */

export type AssetKind = "domain" | "host" | "url" | "cloud_account" | "db" | "store" | "agent";
export type AssetStatus = "verified" | "unverified" | "expired" | "other_machine";

export interface Asset {
  id: string;
  kind: AssetKind;
  value: string;
  env: Environment;
  status: AssetStatus;
  proof_method?: "dns_txt" | "https_file" | "cloud_role" | "external";
  proof_record?: string;
  verify_file_path?: string;
  /** Where Kestiro looks for the TXT record, in order (domains and hosts). */
  dns_names?: string[];
  /** The full URL Kestiro fetches for the file method. */
  verify_file_url?: string;
  verified_at?: ISODate;
  expires_at?: ISODate;
  last_checked_at?: ISODate;
  last_error?: string;
  created_at: ISODate;
}

export interface AssetFilters extends ListParams {
  kind?: AssetKind;
  env?: Environment;
  status?: AssetStatus;
}

export interface AddAssetRequest {
  kind: AssetKind;
  value: string;
  env: Environment;
}

export interface AssetVerifyResult {
  asset: Asset;
  verified: boolean;
  method?: string;
  tried: string[];
  problems?: string[];
  revoked?: boolean;
}

/* ------------------------------------------------------------------ reports */

export interface GenerateReportRequest {
  kind: "findings" | "executive" | "evidence_pack" | "guard_sessions" | "recovery" | "incident";
  format: "pdf" | "docx" | "html" | "md" | "csv" | "json" | "sarif" | "zip";
  project_id?: string;
  subject?: SubjectRef;
  filters?: Record<string, unknown>;
}

export interface Report {
  id: string;
  kind: string;
  format: string;
  title?: string;
  status: "queued" | "generating" | "ready" | "failed";
  size_bytes?: number;
  filename?: string;
  signed?: boolean;
  created_at: ISODate;
  ready_at?: ISODate;
  error?: Problem;
}

/* ------------------------------------------------------------------ evidence */

export interface EvidenceVerification {
  result: "valid" | "invalid" | "inconclusive";
  reasons: string[];
  key_id?: string;
  kind?: string;
  tool?: string;
  tool_version?: string;
  commit?: string;
  signed_at?: ISODate;
  subjects?: { name: string; sha256: string; ok: boolean }[];
  checked_at: ISODate;
}

export type VerifyEvidenceRequest = { ref: string; path?: never } | { path: string; ref?: never };

/* ------------------------------------------------------------------ settings */

export interface ModelInfo {
  ref: string;
  provider: string;
  model: string;
  label?: string;
  local: boolean;
  price_known: boolean;
  input_per_mtok?: number;
  output_per_mtok?: number;
}

export interface ProviderInfo {
  id: string;
  kind: string;
  name?: string;
  base_url?: string;
  /** True only when a key is stored. A provider that needs none reports false with key_source "not_needed". */
  key_configured: boolean;
  /** none: needs a key and has none. not_needed: needs no key (for example a model on this computer). */
  key_source?: "keychain" | "file" | "env" | "none" | "not_needed";
  local: boolean;
}

export interface ModelChoice {
  default?: string;
  verifier?: string;
  local?: string;
  fallbacks?: string[];
}

export interface ModelSettings extends ModelChoice {
  /** "local" uses the models set here; "kestiro" sends unset tasks to Kestiro AI credits. */
  routing?: string;
  providers: ProviderInfo[];
  models: ModelInfo[];
}

/** Guard's optional AI result check (guard.ai_check). Off unless turned on. */
export interface AICheckSettings {
  enabled: boolean;
  model: string;
  /** Seconds to wait for one check; 0 uses the default. */
  timeout_seconds: number;
}

export interface GuardSettings {
  ai_check: AICheckSettings;
  models: ModelInfo[];
  default_timeout_seconds: number;
  max_timeout_seconds: number;
}

export interface ModelTestResult {
  ok: boolean;
  model: string;
  latency_ms?: number;
  cost_usd?: number;
  error_kind?: "auth" | "rate_limit" | "not_found" | "timeout" | "network" | "server" | "unknown";
  message?: string;
}

export interface BudgetLimits {
  per_command_usd: number;
  per_day_usd: number;
  per_month_usd: number;
  alert_at: number;
}

export interface BudgetWindow {
  window: "job" | "day" | "month" | "team";
  team?: string;
  period: string;
  limit_usd: number;
  spent_usd: number;
  remaining_usd: number;
}

export interface ModelUsage {
  provider: string;
  model: string;
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cost_usd: number;
}

export interface BudgetSettings extends BudgetLimits {
  windows: BudgetWindow[];
  usage: ModelUsage[];
}

export interface EnvironmentAutomation {
  environment: Environment;
  level: AutomationLevel;
  max_level: AutomationLevel;
  default_max_level: AutomationLevel;
  raised?: { by: Actor; reason: string; at: ISODate };
}

export interface AutomationSettings {
  environments: EnvironmentAutomation[];
  can_raise: boolean;
}

export type NotificationChannel = "slack" | "email" | "webhook" | "desktop";

export interface NotificationEvents {
  critical_findings: boolean;
  approvals: boolean;
  kill_switch: boolean;
  budget: boolean;
  recovery: boolean;
  desktop: boolean;
}

export interface NotificationSettings extends NotificationEvents {
  channels: {
    channel: NotificationChannel;
    configured: boolean;
    label?: string;
    last_delivery?: { ok?: boolean; at?: ISODate; error?: string };
  }[];
}

export interface NotificationTestResult {
  ok: boolean;
  channel: NotificationChannel;
  message?: string;
}

export interface Preferences {
  sound_enabled: boolean;
  theme: "system" | "dark" | "light";
  quality_3d: "off" | "low" | "high";
}

/* ------------------------------------------------------------------ coverage */

export type CoverageDomainKey =
  | "code_supply_chain"
  | "ci_cd"
  | "apps_apis"
  | "ai_agents"
  | "identity"
  | "cloud_kubernetes"
  | "endpoints_servers"
  | "network_edge"
  | "data_saas"
  | "email_domains"
  | "backups_recovery"
  | "third_parties";

/** Shown as Protected, Kestiro can act, Monitored only, Not covered. */
export type CoverageState = "protected" | "can_act" | "monitored" | "not_covered";

export interface CoverageDomain {
  key: CoverageDomainKey;
  name: string;
  state: CoverageState;
  controls: number;
  open_findings: number;
  open_confirmed_critical?: number;
  how_to_cover?: { title?: string; command?: string; doc_url?: string };
}

export interface Coverage {
  domains: CoverageDomain[];
  summary: Record<CoverageState, number>;
}

export interface Control {
  id: string;
  domain: CoverageDomainKey;
  name: string;
  vendor?: string;
  kind?: string;
  state: CoverageState;
  health: "healthy" | "degraded" | "offline" | "unknown";
  detail?: string;
  last_verified_at?: ISODate;
}

export interface ControlFilters extends ListParams {
  domain?: CoverageDomainKey;
  state?: CoverageState;
}

export interface Playbook {
  id: string;
  name: string;
  trigger: string;
  actions: string[];
  level: AutomationLevel;
  max_level: AutomationLevel;
  scope?: string;
  enabled: boolean;
  approved_by?: Actor;
  simulation?: {
    status: "running" | "done" | "failed";
    ran_at?: ISODate;
    events_replayed?: number;
    would_act?: number;
    would_hold?: number;
    report_id?: string;
  } | null;
}

/** An early-warning advisory alert from the continuous CVE-intel runner. Auto-opened, so a lead,
 * never a verified finding. `priority_text` is the words to show (P0: "Act now (exploited in the wild)"). */
export interface IntelAlert {
  id: string;
  priority: "P0" | "P1" | "P2" | "P3";
  priority_text: string;
  project: string;
  advisory: string;
  ecosystem: string;
  package: string;
  version: string;
  title: string;
  reason: string;
  signal_at: ISODate;
  created_at: ISODate;
  acknowledged: boolean;
  acknowledged_at?: ISODate;
}

export interface IntelAlertFilters {
  project?: string;
  include_acked?: boolean;
  limit?: number;
}

/* ------------------------------------------------------------------ incidents */

export type IncidentStatus = "open" | "contained" | "recovered" | "closed";

export interface Incident {
  id: string;
  title: string;
  kind: string;
  severity: Severity;
  status: IncidentStatus;
  started_at: ISODate;
  detected_at?: ISODate;
  detected_by?: string;
  contained_at?: ISODate;
  closed_at?: ISODate;
  impact_customers?: number;
  impact_revenue?: Money;
  recovery_ids?: string[];
  next_deadline_at?: ISODate;
}

export interface TimelineEntry {
  id: string;
  ts: ISODate;
  kind: string;
  title: string;
  detail?: string;
  actor: Actor;
  subject?: SubjectRef;
}

export interface Deadline {
  id: string;
  regime: "gdpr" | "nis2" | "dora" | "cra" | "sec" | "hipaa" | "state_breach" | "other";
  label: string;
  started_at: ISODate;
  due_at: ISODate;
  status: "running" | "drafted" | "filed" | "missed" | "not_required";
  draft_report_id?: string;
  filed_by?: Actor;
  filed_at?: ISODate;
  reference?: string;
  /** Who the notice goes to. */
  recipient?: string;
  /** The rule that sets the deadline: "GDPR Art. 33". */
  legal_reference?: string;
  /** What the notice must contain. */
  content?: string;
  note?: string;
}

/** Lists that are returned whole, not paged. */
export interface ItemList<T> {
  items: T[];
}
