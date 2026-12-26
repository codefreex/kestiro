import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { confirmWithDevice } from "../deviceConfirm";
import { endpoints } from "../endpoints";
import { qk } from "../keys";
import type { Agent, AgentFilters, GuardDecision, GuardSessionFilters, KillHistoryFilters, KillRequest, KillResult, ListParams, ResumeRequest, SetAgentModeRequest, SignPolicyRequest, Status } from "../types";
import { useCursorList } from "./paged";

export function useAgents(filters: AgentFilters = {}) {
  return useCursorList(qk.guard.agents(filters), (p, o) => endpoints.guard.agents(p, o), filters);
}

export function useAgent(id: string | undefined) {
  return useQuery({ queryKey: qk.guard.agent(id ?? ""), queryFn: ({ signal }) => endpoints.guard.agent(id!, { signal }), enabled: !!id });
}

export function usePolicies() {
  return useQuery({ queryKey: qk.guard.policies(), queryFn: ({ signal }) => endpoints.guard.policies({ signal }) });
}

export function usePolicy(id: string | undefined) {
  return useQuery({ queryKey: qk.guard.policy(id ?? ""), queryFn: ({ signal }) => endpoints.guard.policy(id!, { signal }), enabled: !!id });
}

export function useSavePolicy() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, ...body }: { id: string; yaml: string; base_version: number; reason?: string }) => endpoints.guard.putPolicy(id, body),
    onSuccess: (p) => {
      qc.setQueryData(qk.guard.policy(p.id), p);
      void qc.invalidateQueries({ queryKey: qk.guard.policies() });
    },
  });
}

export function useLintPolicy() {
  return useMutation({ mutationFn: (yaml: string) => endpoints.guard.lintPolicy(yaml) });
}

export function useGuardSessions(filters: GuardSessionFilters = {}) {
  return useCursorList(qk.guard.sessions(filters), (p, o) => endpoints.guard.sessions(p, o), filters);
}

export function useGuardSession(id: string | undefined) {
  return useQuery({ queryKey: qk.guard.session(id ?? ""), queryFn: ({ signal }) => endpoints.guard.session(id!, { signal }), enabled: !!id });
}

export function useGuardCalls(id: string | undefined, params: ListParams & { decision?: GuardDecision } = {}) {
  return useCursorList(qk.guard.calls(id ?? "", params), (p, o) => endpoints.guard.calls(id!, p, o), params, { enabled: !!id });
}

export function useReplaySession() {
  return useMutation({ mutationFn: ({ id, policyYaml }: { id: string; policyYaml?: string }) => endpoints.guard.replay(id, policyYaml) });
}

/** Current kill switches. Kept fresh by the event stream (guard.kill_switch, guard.resumed). */
export function useKillState() {
  return useQuery({ queryKey: qk.guard.kill(), queryFn: ({ signal }) => endpoints.guard.killState({ signal }), refetchInterval: 15_000 });
}

/** POST /guard/kill. The global button sends { scope: "global" }. */
export function useKill() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: KillRequest) => endpoints.guard.kill(body),
    onSuccess: (r: KillResult) => {
      qc.setQueryData(qk.guard.kill(), r.state);
      qc.setQueryData<Status>(qk.status(), (s) => (s ? { ...s, kill: r.state } : s));
      void qc.invalidateQueries({ queryKey: qk.guard.all() });
      void qc.invalidateQueries({ queryKey: qk.status() });
    },
  });
}

export function useResume() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: ResumeRequest) => confirmWithDevice((approval_id) => endpoints.guard.resume({ ...body, approval_id })),
    onSuccess: (state) => {
      qc.setQueryData(qk.guard.kill(), state);
      qc.setQueryData<Status>(qk.status(), (s) => (s ? { ...s, kill: state } : s));
      void qc.invalidateQueries({ queryKey: qk.guard.all() });
      void qc.invalidateQueries({ queryKey: qk.status() });
    },
  });
}

/** PATCH /guard/agents/{id}: monitor or enforce, with a reason for the audit log. */
export function useSetAgentMode() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, ...body }: SetAgentModeRequest & { id: string }) => endpoints.guard.setAgentMode(id, body),
    onSuccess: (a: Agent) => {
      qc.setQueryData(qk.guard.agent(a.id), a);
      void qc.invalidateQueries({ queryKey: qk.guard.all() });
    },
  });
}

/** POST /guard/policies/{id}/sign for the version that was reviewed. */
export function useSignPolicy() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, ...body }: SignPolicyRequest & { id: string }) => endpoints.guard.signPolicy(id, body),
    onSuccess: (p) => {
      qc.setQueryData(qk.guard.policy(p.id), p);
      void qc.invalidateQueries({ queryKey: qk.guard.all() });
    },
  });
}

/** Past stops of every scope, newest first (audit log). */
export function useKillHistory(filters: KillHistoryFilters = {}) {
  return useCursorList(qk.guard.killHistory(filters), (p, o) => endpoints.guard.killHistory(p, o), filters);
}
