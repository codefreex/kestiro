/**
 * Types of the /posture endpoints (docs/api/fragments/posture.openapi.yaml): connected cloud
 * accounts, sign-in directories, GitHub organizations and databases. A Go test keeps them in step
 * with cli/internal/api and cli/pkg/posture.
 */
import type { ISODate, Severity } from "../../api/types";

export type PostureProvider =
  | "aws"
  | "gcp"
  | "azure"
  | "entra"
  | "google_workspace"
  | "okta"
  | "github"
  | "database";

export interface PostureConfig {
  role_arn?: string;
  external_id?: string;
  profile?: string;
  regions?: string[];
  impersonate?: string;
  client_id?: string;
  directory?: string;
  admin_email?: string;
  use_cli?: boolean;
  base_url?: string;
  change_window?: string;
  agents?: string[];
  agent_hosts?: Record<string, string[]>;
  critical?: string[];
  sample_data?: boolean;
}

export interface PostureAccount {
  id: string;
  provider: PostureProvider;
  name: string;
  ref: string;
  config: PostureConfig;
  owner: string;
  code: string;
  project_id: string;
  every_hours: number;
  created_at: ISODate;
  last_check_at?: ISODate;
  status: string;
  last_error: string;
  open: number;
  checking: boolean;
  target: string;
  owned: boolean;
}

export interface PostureAccountInput {
  provider: PostureProvider;
  ref: string;
  name: string;
  owner: string;
  code: string;
  every_hours: number;
  config: PostureConfig;
  secret: string;
}

export interface PostureIssue {
  check: string;
  rule: string;
  title: string;
  severity: Severity;
  cwe: string;
  on: string;
  name: string;
  why: string;
  facts: string[];
  fix: string[];
  owner?: string;
  area: string;
  lead?: boolean;
  at?: ISODate;
  across?: boolean;
  finding?: string;
  finding_uid?: string;
}

export interface PostureGap {
  what: string;
  why: string;
}

export interface PostureCheck {
  id: string;
  account_id: string;
  started_at: ISODate;
  finished_at: ISODate;
  status: string;
  calls: number;
  found: number;
  created: number;
  fixed: number;
  note: string;
}

export interface PostureAccountDetail {
  account: PostureAccount;
  taken_at: ISODate | null;
  resources: number;
  identities: number;
  supplier_rights: number;
  reads: number;
  issues: PostureIssue[];
  not_read: PostureGap[];
  checks: PostureCheck[];
  can_try: string[];
}

export interface PostureFinding {
  account: PostureAccount;
  issue: PostureIssue | null;
  can_try: boolean;
}

export interface PostureIdentity {
  id: string;
  account_id: string;
  account_name: string;
  provider: PostureProvider;
  kind: string;
  name: string;
  email: string;
  active: boolean;
  admin: boolean;
  standing: boolean;
  admin_via: string[];
  mfa: string;
  last_active: ISODate | null;
  unused: boolean;
  keys: number;
  oldest_key: ISODate | null;
  owner: string;
  agent: boolean;
  issues: PostureIssue[];
}

export interface PostureIdentityPage {
  items: PostureIdentity[];
  next_cursor: string | null;
  total?: number | null;
  counts: Record<string, number>;
}

export interface PostureSetupField {
  name: string;
  label: string;
  help: string;
  example: string;
  required: boolean;
}

export interface PostureSetupText {
  label: string;
  text: string;
}

export interface PostureSetupStep {
  text: string;
  copy: PostureSetupText[];
  where?: string;
}

export interface PostureSetup {
  provider: PostureProvider;
  label: string;
  summary: string;
  reads: string[];
  permissions: string[];
  steps: PostureSetupStep[];
  fields: PostureSetupField[];
  secret?: PostureSetupField | null;
  prove?: string;
  limits: string[];
  external_id?: string;
}

export interface SupplierGrant {
  key: string;
  supplier: string;
  app: string;
  kind: string;
  scopes?: string[];
  level: string;
  who?: string[];
  admin?: boolean;
  created?: ISODate;
  last_used?: ISODate;
  expires?: ISODate;
  can_expire?: boolean;
  verified?: boolean | null;
  domains?: string[];
  reaches?: string[];
  revoke: string;
  note?: string;
  account_id: string;
  account_name: string;
  provider: PostureProvider;
  first_seen: ISODate;
  last_seen: ISODate;
  removed_at?: ISODate;
  broad: string;
}

export interface SupplierBreach {
  id: string;
  supplier: string;
  domain: string;
  title: string;
  happened?: ISODate;
  source: string;
  url: string;
  detail: string;
  added_at: ISODate;
  added_by: string;
  closed_at?: ISODate;
  closed_by: string;
}

export interface Supplier {
  name: string;
  level: string;
  grants: SupplierGrant[];
  breaches: SupplierBreach[];
  accounts: number;
  next_end?: ISODate;
}

export interface SupplierChange {
  at: ISODate;
  account_id: string;
  supplier: string;
  app: string;
  kind: string;
  detail: string;
}

export interface PostureSuppliers {
  suppliers: Supplier[];
  changes: SupplierChange[];
  breaches: SupplierBreach[];
  news_on: boolean;
  news_source: string;
}

export interface PostureBreachInput {
  supplier: string;
  domain?: string;
  title?: string;
  happened?: string;
  url?: string;
  detail?: string;
}

export interface SensitiveHit {
  resource: string;
  kind: string;
  place: string;
  matches: number;
  sampled: number;
  example: string;
  checked_at: ISODate;
}

export interface SensitiveReader {
  id: string;
  name: string;
  kind: string;
  level: string;
  agent?: boolean;
  via: string;
}

export interface SensitivePlace {
  account_id: string;
  account_name: string;
  provider: PostureProvider;
  resource: string;
  name: string;
  kind: string;
  public: boolean;
  hits: SensitiveHit[];
  readers: SensitiveReader[];
  owner: string;
}

export interface UnsearchedAccount {
  account_id: string;
  provider: PostureProvider;
  name: string;
  ref: string;
  /** Set when the search is on but did not see everything. */
  why: string;
}

export interface PostureData {
  places: SensitivePlace[];
  not_searched: UnsearchedAccount[];
}

export interface PathStep {
  from: string;
  from_name: string;
  to: string;
  to_name: string;
  text: string;
  proven: boolean;
  finding?: string;
  finding_uid?: string;
}

export interface AttackPath {
  label: string;
  start: string;
  target: string;
  steps: PathStep[];
  controls: string[];
}

export interface PathChoke {
  step: PathStep;
  paths: number;
}

export interface ExposureKinds {
  entries: number;
  assets: number;
  identities: number;
  software: number;
  findings: number;
  controls: number;
  data: number;
  critical: number;
}

export interface ExposureGap {
  account: string;
  what: string;
  why: string;
}

export interface ExposureMap {
  accounts: number;
  nodes: number;
  steps: number;
  kinds: ExposureKinds;
  paths: AttackPath[];
  chokes: PathChoke[];
  complete: boolean;
  assumed: string[];
  unknown: string[];
  unread: ExposureGap[];
  oldest_at?: ISODate;
}

export interface OutsideTry {
  address: string;
  open: boolean;
  result: string;
  folder?: string;
}

export interface OutsideTest {
  finding: string;
  confirmed: boolean;
  tried: OutsideTry[];
  message: string;
}
