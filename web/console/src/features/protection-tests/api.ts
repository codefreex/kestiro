import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, confirmWithDevice } from "../../api";
import type { ISODate, ItemList } from "../../api/types";

// Types and hooks of docs/api/fragments/validate.openapi.yaml (protection tests and wrong alarms).
// Kept here, not in src/api/types.ts, which mirrors the main contract only.

export type ProtectionLayerId = "edge" | "app" | "host" | "agents" | "packages";
export type TestOutcome = "stopped" | "noticed" | "missed" | "not_running" | "switched_off" | "let_through" | "wrong_alarm" | "skipped" | "ended" | "broken";

export interface AttackTechnique {
  list: "MITRE ATT&CK" | "MITRE ATLAS";
  id: string;
  name: string;
}

/** One small harmless action that a layer should notice or stop. */
export interface ProtectionTest {
  id: string;
  title: string;
  does: string;
  touches: string;
  clean_up: string;
  area: string;
  area_name: string;
  techniques: AttackTechnique[] | null;
  /** Ordinary use that must be let through. */
  normal: boolean;
  needs?: string;
}

export interface ProtectionTestPlace {
  asset_id: string;
  address: string;
  production: boolean;
}

export interface ProtectionTestOptions {
  tests?: string[];
  web?: string;
  web_area?: string;
  production?: boolean;
  destination?: string;
  controls?: string[];
}

export interface ProtectionTestSchedule {
  id: string;
  name: string;
  options: ProtectionTestOptions;
  every_seconds: number;
  next_at: ISODate;
  last_run?: string;
  last_note?: string;
  created_by?: string;
  created_at: ISODate;
}

/** Another security tool of the person, watched through the log file it writes. */
export interface ProtectionTestTool {
  id: string;
  name: string;
  log_path: string;
  stopped_words: string[] | null;
  tests: string[] | null;
  created_at: ISODate;
  created_by?: string;
}

export interface ProtectionTestOverview {
  tests: ProtectionTest[];
  places: ProtectionTestPlace[];
  schedules: ProtectionTestSchedule[];
  tools: ProtectionTestTool[];
}

export type ProtectionTestStep = ProtectionTest & {
  will_run: boolean;
  why_not?: string;
  target: string;
  asset_id?: string;
  expect: string;
  expect_text: string;
  control?: string;
  mode?: string;
};

export interface ProtectionTestPlan {
  id: string;
  made_at: ISODate;
  expires_at: ISODate;
  options: ProtectionTestOptions;
  steps: ProtectionTestStep[];
  notes: string[] | null;
}

export interface ProtectionTestResult {
  id: string;
  test: string;
  title: string;
  techniques: AttackTechnique[] | null;
  target: string;
  asset_id?: string;
  marker?: string;
  normal: boolean;
  expected: string;
  expected_layer: string;
  expected_layer_name: string;
  observed_layer?: string;
  observed_layer_name?: string;
  result: TestOutcome;
  result_label: string;
  good: boolean;
  counts: boolean;
  why: string;
  fix?: string;
  started_at: ISODate;
  took_ms: number;
  noticed_ms?: number;
  events?: string[];
  finding?: string;
  cleaned_up: boolean;
  left_behind?: string;
}

export interface ProtectionTestRun {
  id: string;
  plan_id: string;
  schedule_id?: string;
  started_at: ISODate;
  finished_at?: ISODate;
  state: "running" | "finished" | "ended" | "broken";
  started_by: string;
  computer: string;
  results: ProtectionTestResult[];
  good: number;
  bad: number;
  not_run: number;
  note?: string;
  signed_ref?: string;
  signed_by?: string;
}

export interface LayerReturn {
  id: number;
  layer: ProtectionLayerId;
  name: string;
  at: ISODate;
  from: string;
  to: string;
  reason: string;
  wrong: number;
  stopped: number;
  /** Pages and rules with a setting of their own: those that only record now too, and those that go on blocking. */
  note?: string;
}

export interface WrongAlarm {
  id: number;
  layer: ProtectionLayerId;
  ref: string;
  source: "person" | "test";
  note?: string;
  at: ISODate;
  by?: string;
}

export interface WrongAlarmLimit {
  on: boolean;
  count: number;
  percent: number;
  at_least: number;
  hours: number;
}

export type WrongAlarmLayer = WrongAlarmLimit & {
  layer: ProtectionLayerId;
  name: string;
  set_by?: string;
  mode: "monitor" | "block" | "off";
  mode_label: string;
  wrong: number;
  stopped: number;
  share: number;
  over: boolean;
  last_revert?: LayerReturn;
};

export interface WrongAlarmOverview {
  layers: WrongAlarmLayer[];
  alarms: WrongAlarm[];
  reverts: LayerReturn[];
}

export interface MarkedWrongAlarm {
  layer: ProtectionLayerId;
  revert?: LayerReturn;
}

const keys = {
  all: ["protection-tests"] as const,
  overview: ["protection-tests", "overview"] as const,
  runs: ["protection-tests", "runs"] as const,
  run: (id: string) => ["protection-tests", "runs", id] as const,
  alarms: ["wrong-alarms"] as const,
};

export function useProtectionTests() {
  return useQuery({ queryKey: keys.overview, queryFn: ({ signal }) => api.get<ProtectionTestOverview>("protection-tests", undefined, { signal }) });
}

export function useProtectionTestRuns() {
  return useQuery({ queryKey: keys.runs, queryFn: ({ signal }) => api.get<ItemList<ProtectionTestRun>>("protection-tests/runs", undefined, { signal }), refetchInterval: 15_000 });
}

/** One run, read again every second while it goes on. */
export function useProtectionTestRun(id: string) {
  return useQuery({
    queryKey: keys.run(id),
    queryFn: ({ signal }) => api.get<ProtectionTestRun>(`protection-tests/runs/${encodeURIComponent(id)}`, undefined, { signal }),
    refetchInterval: (q) => (q.state.data?.state === "running" ? 1000 : false),
  });
}

export function useWrongAlarms() {
  return useQuery({ queryKey: keys.alarms, queryFn: ({ signal }) => api.get<WrongAlarmOverview>("wrong-alarms", undefined, { signal }), refetchInterval: 30_000 });
}

function useChange<V, R>(key: readonly string[], run: (v: V) => Promise<R>) {
  const qc = useQueryClient();
  return useMutation({ mutationFn: run, onSuccess: () => void qc.invalidateQueries({ queryKey: key }) });
}

export interface PlanRequest {
  tests?: string[];
  web?: string;
  web_layer?: "edge" | "app";
  production?: boolean;
  destination?: string;
  tools?: string[];
}

export function usePlanTests() {
  return useMutation({ mutationFn: (body: PlanRequest) => api.post<ProtectionTestPlan>("protection-tests/plans", body) });
}

export function useRunPlan() {
  return useChange(keys.all, (plan_id: string) => api.post<ProtectionTestRun>("protection-tests/runs", { plan_id }));
}

export function useAddSchedule() {
  return useChange(keys.all, (body: { plan_id: string; name: string; every_seconds: number }) => api.post<ProtectionTestSchedule>("protection-tests/schedules", body));
}

export function useRemoveSchedule() {
  return useChange(keys.all, (id: string) => api.del<void>(`protection-tests/schedules/${encodeURIComponent(id)}`));
}

export function useAddTool() {
  return useChange(keys.all, (body: { name: string; log_path: string }) => api.post<ProtectionTestTool>("protection-tests/tools", body));
}

export function useRemoveTool() {
  return useChange(keys.all, (id: string) => api.del<void>(`protection-tests/tools/${encodeURIComponent(id)}`));
}

/** The mark that reaches the limit switches blocking off, so the person confirms it on their device. */
export function useMarkWrongAlarm() {
  return useChange(keys.alarms, (body: { ref: string; note?: string }) => confirmWithDevice((approval_id) => api.post<MarkedWrongAlarm>("wrong-alarms", { ...body, approval_id })));
}

export function useUnmarkWrongAlarm() {
  return useChange(keys.alarms, (ref: string) => api.post<void>("wrong-alarms/unmark", { ref }));
}

export function useSetLimit() {
  return useChange(keys.alarms, ({ layer, ...body }: WrongAlarmLimit & { layer: ProtectionLayerId; reason?: string }) =>
    confirmWithDevice((approval_id) => api.put<WrongAlarmLayer>(`wrong-alarms/limits/${layer}`, { ...body, approval_id })),
  );
}

/** A tighter limit takes a layer out of blocking sooner. */
export function isTighter(was: WrongAlarmLimit, now: WrongAlarmLimit): boolean {
  return now.on && (!was.on || now.count < was.count || now.percent < was.percent || now.at_least < was.at_least || now.hours > was.hours);
}
