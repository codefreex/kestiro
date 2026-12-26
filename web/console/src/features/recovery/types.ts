import type { ISODate } from "../../api/types";
import type { Severity } from "@kestiro/ui";

// Types of docs/api/fragments/resilience.openapi.yaml. A Go test
// (TestResilience_GoTypesMatchConsoleTypes) keeps them in step with the server.

export type CheckKind = "backup" | "watch" | "compare" | "jobs" | "health";
export type RunStatus = "ok" | "attention" | "failed";

export interface CheckRun {
  id: string;
  item_id: string;
  what: "check" | "restore" | "burst";
  status: RunStatus;
  summary: string;
  result: unknown;
  by: string;
  started_at: ISODate;
  finished_at: ISODate;
}

export interface RecoveryCheck {
  id: string;
  kind: CheckKind;
  kind_label: string;
  name: string;
  config: unknown;
  every_minutes: number;
  created_at: ISODate;
  updated_at: ISODate;
  last_run: CheckRun | null;
  last_restore?: CheckRun;
  running: boolean;
  proven_ms: number;
  proven_at: ISODate | null;
  looked_at: ISODate | null;
  files: number;
  problem: string;
}

export interface RecoveryCheckInput {
  kind: CheckKind;
  name: string;
  every_minutes: number;
  config: unknown;
}

export interface OwnRule {
  name: string;
  sql: string;
}

export interface BackupConfig {
  holds: "postgres" | "mysql" | "files" | "storage" | "cloud";
  protects: string;
  folder: string;
  storage: string;
  prefix: string;
  account: string;
  resource: string;
  pattern: string;
  max_age_hours: number;
  test_every_days: number;
  goal_minutes: number;
  image: string;
  rules: OwnRule[] | null;
}

export interface BackupCopy {
  name: string;
  size: number;
  at: ISODate;
  version?: string;
  folder?: boolean;
  unfinished?: boolean;
}

export interface BackupQuestion {
  id: string;
  title: string;
  state: "good" | "bad" | "unknown";
  detail: string;
  fix?: string;
  severity?: Severity;
}

export interface BackupResult {
  newest: BackupCopy | null;
  oldest: BackupCopy | null;
  copies: number;
  tests: BackupQuestion[] | null;
  proven_ms: number;
  proven_at: ISODate | null;
  issues: unknown[] | null;
}

export interface RestoredTable {
  name: string;
  rows: number;
  live: number | null;
}

export interface RestoreResult {
  copy: BackupCopy;
  passed: boolean;
  image?: string;
  fetch_ms: number;
  start_ms: number;
  load_ms: number;
  check_ms: number;
  total_ms: number;
  tables?: RestoredTable[];
  rows: number;
  files: number;
  compared: number;
  problems: string[] | null;
  notes: string[] | null;
  manual?: boolean;
}

export interface WatchConfig {
  folder: string;
  storage: string;
  prefix: string;
  action: "alert" | "hold";
  min_files: number;
  playbook: string;
  device: string;
}

export interface WarningStep {
  what: string;
  state: "done" | "asked" | "failed";
  detail: string;
  at: ISODate;
}

export interface WarningResult {
  kind: "encryption" | "deletion";
  session: string;
  first_at: ISODate;
  found_at: ISODate;
  last_at: ISODate;
  files: number;
  of: number;
  suffix?: string;
  note?: string;
  examples: string[] | null;
  place: string;
  host: string;
  device?: string;
  incident_id?: string;
  approval_id?: string;
  answered?: boolean;
  recorded: number;
  safe_ms: number;
  asked_ms: number;
  steps: WarningStep[] | null;
  handled_by?: string;
}

export interface CompareConfig {
  stripe: string;
  store: string;
  database: string;
  table: OrderColumns;
  days: number;
  wait_minutes: number;
}

export interface OrderColumns {
  name: string;
  id: string;
  number: string;
  payment: string;
  amount: string;
  cents: boolean | null;
  currency: string;
  status: string;
  refunded: string;
  created: string;
}

export interface JobStage {
  name: string;
  done: string;
  set?: Record<string, string>;
  task?: string;
}

export interface JobWay {
  set?: Record<string, string>;
  task?: string;
}

export interface JobsConfig {
  agents: boolean;
  place: string;
  table: string;
  key: string;
  moved: string;
  only: string;
  stuck_minutes: number;
  steps: JobStage[] | null;
  back: JobWay;
  days: number;
}

export interface HealthConfig {
  place: string;
  rules: OwnRule[] | null;
  ignore: string[] | null;
}

export interface CaseRef {
  where: string;
  id: string;
  link?: string;
}

export interface CaseOption {
  id: string;
  label: string;
  steps: RepairStep[];
}

export interface RecoveryCase {
  id: string;
  rule: string;
  title: string;
  explain: string;
  severity: Severity;
  amount?: string;
  at: ISODate | null;
  refs: CaseRef[] | null;
  options: CaseOption[] | null;
  finding_id?: string;
  finding_uid?: string;
}

export interface CompareResult {
  since: ISODate;
  payments: number;
  orders: number;
  rows: number;
  matching: number;
  cases: RecoveryCase[] | null;
  columns: OrderColumns | null;
  notes: string[] | null;
  different: number;
}

export interface JobsResult {
  looked: number;
  finished: number;
  stopped_after: Record<string, number> | null;
  cases: RecoveryCase[] | null;
  notes: string[] | null;
}

export interface DataFault {
  rule: string;
  table: string;
  column: string;
  title: string;
  detail: string;
  fix: string;
  rows: number;
  of: number;
  examples: string[] | null;
  severity: Severity;
  sure: boolean;
  finding_id?: string;
  finding_uid?: string;
}

export interface HealthResult {
  tables: number;
  rows: number;
  checks: number;
  faults: DataFault[] | null;
  skipped: string[] | null;
}

export interface RepairStep {
  kind: "write" | "task";
  case: string;
  text: string;
  link?: string;
  place?: string;
  store?: boolean;
  table?: string;
  key?: string;
  row?: string;
  from?: Record<string, string>;
  to?: Record<string, string>;
  state: string;
  detail?: string;
}

export type RepairStatus = "draft" | "waiting" | "applying" | "applied" | "partly" | "failed";

export interface Repair {
  id: string;
  item_id: string;
  run_id: string;
  status: RepairStatus;
  digest: string;
  steps: RepairStep[] | null;
  approved_by: string;
  approval_id: string;
  note: string;
  created_at: ISODate;
  updated_at: ISODate;
}

export interface RecoveryPlace {
  name: string;
  kind: string;
  label: string;
  where: string;
}

export interface RecoveryPlaces {
  databases: RecoveryPlace[];
  shops: RecoveryPlace[];
  stripe: RecoveryPlace[];
  storage: RecoveryPlace[];
  folders: RecoveryPlace[];
  accounts: RecoveryPlace[];
  plans: string[];
  can_restore: boolean;
  restore_why: string;
}

export type SiteService = "wordpress" | "woocommerce" | "shopify" | "stripe";

export interface SiteItem {
  kind: string;
  name: string;
  version?: string;
  state?: string;
  detail?: string;
}

export interface SiteIssue {
  rule: string;
  title: string;
  on: string;
  why: string;
  fix: string;
  severity: Severity;
}

export interface SiteReport {
  service: SiteService;
  name: string;
  url: string;
  account: string;
  version: string;
  taken_at: ISODate;
  items: SiteItem[];
  issues: SiteIssue[];
  not_read: string[];
  checks: number;
}

export interface Site {
  id: string;
  service: SiteService;
  service_name: string;
  name: string;
  url: string;
  connected: boolean;
  recorded: string;
  report: SiteReport | null;
  problem: string;
  looked_at: ISODate | null;
}
