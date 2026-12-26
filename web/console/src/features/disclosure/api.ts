// The Disclosure pages' own types and calls: docs/api/fragments/desk.openapi.yaml. They stay in
// this feature; src/api/types.ts mirrors the main contract only.
import { useMutation, useQuery, useQueryClient, type UseQueryOptions } from "@tanstack/react-query";
import { api } from "../../api/client";
import { confirmWithDevice } from "../../api/deviceConfirm";
import { useCursorList } from "../../api/hooks/paged";
import type { ListParams, Page, Severity } from "../../api/types";
import type { PentestProof } from "../livetests/api";

export type DisclosurePlatformId = "hackerone" | "bugcrowd" | "intigriti" | "yeswehack" | "huntr" | "immunefi" | "hackenproof" | "github" | "vendor";

export interface AddProgrammeRequest {
  from: "platform" | "file" | "security_txt" | "manual";
  platform?: string;
  handle?: string;
  file?: string;
  host?: string;
  name?: string;
  url?: string;
  email?: string;
  in_scope?: string[];
  out_of_scope?: string[];
}

export interface AllowTestingRequest {
  quote: string;
  safe_harbour: string;
  days: number;
  approval_id?: string;
}

export interface CheckTargetRequest {
  target: string;
}

export interface DisclosureAcceptance {
  platform?: DisclosurePlatformId;
  since: string;
  counted: number;
  accepted: number;
  rate: number;
  enough: boolean;
}

export interface DisclosureAuthorization {
  by: string;
  at: string;
  expires_at: string;
  quote: string;
  safe_harbour: string;
  scope_digest: string;
  approval_id: string;
  device: string;
}

export interface DisclosureCVE {
  id?: string;
  requested_at?: string;
  requested_by?: string;
  via?: string;
  device?: string;
  file?: string;
}

export interface DisclosureCap {
  platform: DisclosurePlatformId;
  limit: number;
  earned: number;
  used: number;
  unclear?: number;
  next?: string;
}

export interface DisclosureChange {
  at: string;
  added?: DisclosureScopeItem[];
  removed?: DisclosureScopeItem[];
  rules?: string[];
}

export interface DisclosureCheck {
  id: string;
  title: string;
  ok: boolean;
  detail: string;
  late?: boolean;
}

export interface DisclosureClock {
  deadline_at: string;
  extended_to?: string;
  extended_by?: string;
  why?: string;
  fix_at?: string;
  fix_version?: string;
  fix_url?: string;
  replied_at?: string;
  reminded?: number[];
}

export interface DisclosureContact {
  kind: string;
  value: string;
  source?: string;
}

export interface DisclosureCopy {
  id: string;
  kind: "code" | "live";
  target?: string;
  scope_entry?: string;
  scope_ref?: string;
  repo: string;
  key: string;
  ref?: string;
  commit?: string;
  licence?: string;
  program_id?: string;
  state: "fetching" | "ready" | "scanning" | "proving" | "fixing" | "done" | "stopped" | "not_allowed" | "failed";
  note?: string;
  bytes?: number;
  files?: number;
  package?: DisclosurePackage;
  private_reports?: boolean;
  max_prove: number;
  found: number;
  tried: number;
  proven: number;
  not_tried?: number;
  reports: string[];
  held?: DisclosureHeld[];
  started_by: string;
  created_at: string;
  updated_at: string;
}

export interface DisclosureDraft {
  title: string;
  summary: string;
  impact: string;
  steps: string;
  proof: string;
  fix: string;
  references?: string[];
  fields?: Record<string, string>;
  model_used?: string;
}

export interface DisclosureDue {
  report: string;
  title: string;
  at: string;
  days: number;
}

export interface DisclosureDupMatch {
  source: string;
  ref: string;
  title: string;
  url?: string;
  score: number;
  why: string;
}

export interface DisclosureDuplicate {
  checked_at: string;
  score: number;
  matches: DisclosureDupMatch[];
  checked: string[];
  not_checked?: string[];
  override?: DisclosureOverride;
}

export interface DisclosureEvidence {
  folder: string;
  key_id: string;
  commit?: string;
  method?: string;
  reason?: string;
  checked_at: string;
  test_path?: string;
  command?: string;
  marker?: string;
  test?: string;
  output?: string;
  requests?: { method: string; url: string; status: number; account?: string; answer?: string }[];
}

export interface DisclosureFixEdit {
  at: string;
  version?: string;
  url?: string;
}

export interface DisclosureHeld {
  finding: string;
  title: string;
  severity: Severity;
  why: string;
}

export interface DisclosureKeyRequest {
  key: string;
}

export interface DisclosureLedger {
  findings: DisclosurePage[];
  cves: number;
  projects: number;
  fixes_sent: number;
  fixed: number;
  median_days_to_fix?: number;
}

export interface DisclosureLimitRequest {
  limit: number;
}

export interface DisclosureLog {
  entries: DisclosureLogEntry[];
  checked: number;
  broken: number;
}

export interface DisclosureLogEntry {
  seq: number;
  at: string;
  actor: string;
  kind: string;
  subject: string;
  detail?: Record<string, unknown>;
  hash: string;
}

export interface DisclosureMailRequest {
  channel_id: string;
}

export interface DisclosureOutcomeEdit {
  outcome: string;
  note?: string;
  bounty?: string;
  cve?: string;
}

export interface DisclosureOutgoing {
  channel: "api" | "advisory" | "email" | "form";
  to: string;
  title: string;
  body: string;
  request?: Record<string, unknown>;
  fields?: Record<string, string>;
  submit_url?: string;
}

export interface DisclosureOverride {
  by: string;
  at: string;
  reason: string;
}

export interface DisclosureOverview {
  on: boolean;
  stopped?: string;
  programmes: number;
  programmes_changed: number;
  reports: Record<string, number>;
  acceptance: DisclosureAcceptance;
  platforms: DisclosurePlatformLine[];
  pauses: DisclosurePause[];
  median_review_seconds?: number;
  next: DisclosureDue[];
  ledger: DisclosureLedger;
  mail_channel: string;
  mail_channels: { id: string; name: string }[];
  public_folder: string;
}

export interface DisclosurePackage {
  ecosystem: string;
  name: string;
  version?: string;
}

export interface DisclosurePage {
  slug: string;
  title: string;
  severity: string;
  cvss: string;
  cvss_score: number;
  cwe?: string;
  cve?: string;
  project: string;
  repository?: string;
  package?: DisclosurePackage;
  file: string;
  summary: string;
  impact: string;
  steps: string;
  fix: string;
  fixed_in?: string;
  fix_url?: string;
  reported_at: string;
  fixed_at?: string;
  published_at: string;
  days_to_fix?: number;
  we_sent_a_fix: boolean;
  commit?: string;
  proof_key: string;
  credit: string;
}

export interface DisclosurePatch {
  diff: string;
  test_path: string;
  command?: string;
  failed_before: boolean;
  passed_after: boolean;
  suite_passed?: boolean;
  proof?: string;
  base?: string;
}

export interface DisclosurePause {
  id: string;
  scope: string;
  kind: "brake" | "manual";
  reason: string;
  paused_at: string;
  paused_by: string;
  liftable_at: string;
  lifted_at?: string;
  lifted_by?: string;
  lift_reason?: string;
}

export interface DisclosurePauseRequest {
  platform: string;
  reason: string;
}

export interface DisclosurePlatformLine {
  id: DisclosurePlatformId;
  name: string;
  import: string;
  import_note: string;
  channel: "api" | "advisory" | "email" | "form";
  submit_note: string;
  outcomes_read: boolean;
  needs_key: boolean;
  key_help?: string;
  connected: boolean;
  bounty: boolean;
  severity_scale: string;
  cap: DisclosureCap;
  acceptance: DisclosureAcceptance;
  paused?: string;
  sent: number;
}

export interface DisclosurePreview {
  html: string;
}

export interface DisclosureProgram {
  id: string;
  platform: DisclosurePlatformId;
  handle: string;
  name: string;
  url?: string;
  submit_url?: string;
  state: "active" | "closed";
  state_note?: string;
  rules: DisclosureRules;
  scope: DisclosureScopeItem[];
  contacts?: DisclosureContact[];
  source: string;
  source_ref?: string;
  synced_at?: string;
  sync_error?: string;
  expires_at?: string;
  change?: DisclosureChange;
  authorization?: DisclosureAuthorization;
  created_at: string;
  created_by: string;
  updated_at: string;
}

export interface DisclosurePublication {
  at: string;
  by: string;
  slug: string;
  approval_id: string;
  device: string;
  digest: string;
}

export interface DisclosurePublishState {
  allowed: boolean;
  why: string;
  from?: string;
}

export interface DisclosureReasonRequest {
  reason: string;
  approval_id?: string;
}

export interface DisclosureReport {
  id: string;
  copy_id: string;
  program_id: string;
  finding_id: string;
  finding_uid: string;
  platform: DisclosurePlatformId;
  channel: "api" | "advisory" | "email" | "form";
  state: "review" | "ready" | "handed" | "sent" | "closed" | "dropped";
  kind: "code" | "live";
  severity: Severity;
  found_severity: Severity;
  confidence: number;
  cvss: string;
  cwe?: string;
  rule_id: string;
  file: string;
  line?: number;
  repo?: string;
  target?: string;
  scope_entry?: string;
  scope_ref?: string;
  package?: DisclosurePackage;
  draft: DisclosureDraft;
  evidence: DisclosureEvidence;
  patch?: DisclosurePatch;
  patch_note?: string;
  duplicate: DisclosureDuplicate;
  reviewed?: DisclosureReviewed;
  opened_at?: string;
  approval_id?: string;
  send_note?: string;
  sent?: DisclosureSent;
  outcome?: string;
  outcome_at?: string;
  outcome_note?: string;
  remote_state?: string;
  remote_read_at?: string;
  triaged_at?: string;
  bounty?: string;
  clock?: DisclosureClock;
  cve?: DisclosureCVE;
  offered?: DisclosureSent;
  publication?: DisclosurePublication;
  drop_reason?: string;
  created_at: string;
  updated_at: string;
}

export interface DisclosureReportEdit {
  title?: string;
  summary?: string;
  impact?: string;
  steps?: string;
  proof?: string;
  fix?: string;
  references?: string[];
  fields?: Record<string, string>;
  severity?: string;
  cvss?: string;
  channel?: string;
}

export interface DisclosureReviewed {
  by: string;
  at: string;
  digest: string;
  seconds?: number;
}

export interface DisclosureRule {
  answer: "yes" | "no" | "unknown";
  quote?: string;
  by?: string;
}

export interface DisclosureRules {
  automation: DisclosureRule;
  ai_reports: DisclosureRule;
  safe_harbour: "full" | "partial" | "none" | "unknown";
  safe_harbour_quote?: string;
  safe_harbour_by?: string;
  publish: DisclosureRule;
  rate_per_second?: number;
  user_agent?: string;
  headers?: Record<string, string>;
  not_accepted?: string[];
  policy_url?: string;
  policy?: string;
}

export interface DisclosureRulesEdit {
  automation?: DisclosureRule;
  ai_reports?: DisclosureRule;
  publish?: DisclosureRule;
  safe_harbour?: string;
  safe_harbour_quote?: string;
  rate_per_second?: number;
  user_agent?: string;
  headers?: Record<string, string>;
}

export interface DisclosureScopeAnswer {
  target: string;
  allowed: boolean;
  why: string;
  match?: DisclosureScopeItem;
}

export interface DisclosureScopeItem {
  kind: string;
  value: string;
  in_scope: boolean;
  bounty?: boolean;
  max_severity?: string;
  note?: string;
  ref?: string;
}

export interface DisclosureSent {
  at: string;
  by: string;
  via: string;
  to: string;
  reference?: string;
  url?: string;
  fork?: string;
  approval_id: string;
  device: string;
  digest: string;
  file?: string;
}

export interface DisclosureView {
  report: DisclosureReport;
  program: DisclosureProgram;
  outgoing: DisclosureOutgoing;
  digest: string;
  checks: DisclosureCheck[];
  ready: boolean;
  can_send: boolean;
  send_problem?: string;
  publish: DisclosurePublishState;
}

export interface ExtendDeadlineRequest {
  until: string;
  reason: string;
}

export interface ReleaseRequest {
  approval_id?: string;
  via_github?: boolean;
}

export interface ReportReadRequest {
  digest: string;
}

export interface ReportSubmittedRequest {
  reference?: string;
  url?: string;
}

export interface StartResearchRequest {
  repo: string;
  ref?: string;
  program_id?: string;
  max_prove?: number;
  budget_usd?: number;
}

export interface StartTestRequest {
  programme_id: string;
  target: string;
}

export interface SyncProgrammeRequest {
  still_holds?: boolean;
}

/* ------------------------------------------------------------------ reading */

const enc = encodeURIComponent;
const all = ["disclosure"] as const;
const key = {
  all,
  overview: () => [...all, "overview"] as const,
  log: (subject?: string) => [...all, "log", subject ?? ""] as const,
  pages: () => [...all, "pages"] as const,
  programmes: () => [...all, "programmes"] as const,
  programme: (id: string) => [...all, "programme", id] as const,
  research: () => [...all, "research"] as const,
  reports: (f: ReportFilter) => [...all, "reports", f] as const,
  report: (id: string) => [...all, "report", id] as const,
  proof: (id: string) => [...all, "proof", id] as const,
  preview: (id: string) => [...all, "preview", id] as const,
};

export interface ReportFilter extends ListParams {
  state?: DisclosureReport["state"];
  platform?: DisclosurePlatformId;
}

export const isRunning = (c: DisclosureCopy) => c.state !== "done" && c.state !== "stopped" && c.state !== "failed" && c.state !== "not_allowed";

const get = <T>(path: string, query?: Record<string, string | undefined>) => ({ signal }: { signal?: AbortSignal }) => api.get<T>(path, query, { signal });

export const useDisclosure = () => useQuery({ queryKey: key.overview(), queryFn: get<DisclosureOverview>("disclosure") });
export const useDisclosureLog = (subject?: string) => useQuery({ queryKey: key.log(subject), queryFn: get<DisclosureLog>("disclosure/log", { subject }) });
export const useDisclosurePages = () => useQuery({ queryKey: key.pages(), queryFn: get<DisclosureLedger>("disclosure/pages") });
export const useProgrammes = () => useCursorList<DisclosureProgram, ListParams>(key.programmes(), (p, o) => api.get<Page<DisclosureProgram>>("disclosure/programmes", { ...p }, o), {});
export const useProgramme = (id: string) => useQuery({ queryKey: key.programme(id), queryFn: get<DisclosureProgram>(`disclosure/programmes/${enc(id)}`) });
/** Research runs for minutes: the list is read again while something runs. */
export const useResearch = () =>
  useQuery({
    queryKey: key.research(),
    queryFn: get<Page<DisclosureCopy>>("disclosure/research", { limit: "100" }),
    refetchInterval: ((q) => (q.state.data?.items.some(isRunning) ? 2000 : false)) as UseQueryOptions<Page<DisclosureCopy>>["refetchInterval"],
  });
export const useDisclosureReports = (f: ReportFilter) =>
  useCursorList<DisclosureReport, ReportFilter>(key.reports(f), (p, o) => api.get<Page<DisclosureReport>>("disclosure/reports", { ...p }, o), f);
/** open starts the review time: only the review page asks for it. */
export const useDisclosureReport = (id: string) =>
  useQuery({ queryKey: key.report(id), queryFn: get<DisclosureView>(`disclosure/reports/${enc(id)}`, { open: "true" }) });
export const useDisclosureProof = (id: string) => useQuery({ queryKey: key.proof(id), queryFn: get<PentestProof>(`disclosure/reports/${enc(id)}/proof`) });
export const useDisclosurePreview = (id: string) => useQuery({ queryKey: key.preview(id), queryFn: get<DisclosurePreview>(`disclosure/reports/${enc(id)}/preview`) });

/* ------------------------------------------------------------------ changing */

/** Every change here can move limits, lists and counts, so all of Disclosure is read again. */
function useChange<A, T>(run: (a: A) => Promise<T>) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: run,
    onSettled: () => Promise.all([qc.invalidateQueries({ queryKey: key.all }), qc.invalidateQueries({ queryKey: ["approvals"] })]),
  });
}

export const useTurn = () => useChange((on: boolean) => api.post<DisclosureOverview>(`disclosure/${on ? "on" : "off"}`));
export const useMailChannel = () => useChange((b: DisclosureMailRequest) => api.put<DisclosureOverview>("disclosure/mail", b));
export const usePause = () => useChange((b: DisclosurePauseRequest) => api.post<DisclosurePause>("disclosure/pauses", b));
export const useLiftPause = () => useChange(({ id, reason }: { id: string; reason: string }) => api.post(`disclosure/pauses/${enc(id)}/lift`, { reason }));
export const useLimit = () => useChange(({ id, limit }: { id: string; limit: number }) => api.put(`disclosure/platforms/${enc(id)}/limit`, { limit }));
export const usePlatformKey = () => useChange(({ id, value }: { id: string; value: string }) => api.put(`disclosure/platforms/${enc(id)}/key`, { key: value }));

export const useAddProgramme = () => useChange((b: AddProgrammeRequest) => api.post<DisclosureProgram>("disclosure/programmes", b));
export const useRemoveProgramme = () => useChange((id: string) => api.del(`disclosure/programmes/${enc(id)}`));
export const useRules = () => useChange(({ id, rules }: { id: string; rules: DisclosureRulesEdit }) => api.put<DisclosureProgram>(`disclosure/programmes/${enc(id)}/rules`, rules));
export const useAllow = () =>
  useChange(({ id, ...b }: AllowTestingRequest & { id: string }) => confirmWithDevice((approval_id) => api.post<DisclosureProgram>(`disclosure/programmes/${enc(id)}/allow`, { ...b, approval_id })));
export const useProgrammeAction = () =>
  useChange(({ id, action, body }: { id: string; action: "revoke" | "accept-change" | "sync"; body?: SyncProgrammeRequest }) => api.post<DisclosureProgram>(`disclosure/programmes/${enc(id)}/${action}`, body));
export const useCheckTarget = () => useMutation({ mutationFn: ({ id, target }: { id: string; target: string }) => api.post<DisclosureScopeAnswer>(`disclosure/programmes/${enc(id)}/check`, { target }) });

export const useStartResearch = () => useChange((b: StartResearchRequest) => api.post<DisclosureCopy>("disclosure/research", b));
export const useStartTest = () => useChange((b: StartTestRequest) => api.post<DisclosureCopy>("disclosure/tests", b));
export const useStopResearch = () => useChange((id: string) => api.post(`disclosure/research/${enc(id)}/stop`));
export const useRemoveCopy = () => useChange((id: string) => api.del(`disclosure/research/${enc(id)}`));

export type ReportAction = "drop" | "restore" | "not-duplicate" | "duplicate-check" | "submitted" | "not-submitted" | "outcome" | "answer" | "fixed" | "extend" | "read";
export const useEditReport = () => useChange(({ id, edit }: { id: string; edit: DisclosureReportEdit }) => api.patch<DisclosureView>(`disclosure/reports/${enc(id)}`, edit));
export const useReportAction = () => useChange(({ id, action, body }: { id: string; action: ReportAction; body?: object }) => api.post<DisclosureView>(`disclosure/reports/${enc(id)}/${action}`, body));
export const useUnpublish = () => useChange((id: string) => api.del<DisclosureView>(`disclosure/reports/${enc(id)}/publish`));

export type Release = "submit" | "cve" | "offer-fix" | "publish";
/** Sends one item. The person confirms exactly this item with their device; nothing goes out before. */
export const useRelease = () =>
  useChange(({ id, what, via_github }: { id: string; what: Release; via_github?: boolean }) =>
    confirmWithDevice((approval_id) => api.post<DisclosureView>(`disclosure/reports/${enc(id)}/${what}`, { approval_id, via_github })),
  );
