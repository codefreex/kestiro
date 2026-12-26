// API client and hooks for what happens to a fix after it is made (docs/api/fragments/fixes.openapi.yaml):
// where a pull request would go, undo, the rules for merging, and checks after a deploy.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, qk, useFixChange, type DeployCheck, type DeployCheckRequest, type Fix, type FixProposal, type FixRules, type FixRulesInput, type Job, type Page } from "../../api";

const enc = encodeURIComponent;

export const fixEndpoints = {
  /** Where the pull request would go. Changes nothing. */
  proposal: (id: string, signal?: AbortSignal) => api.get<FixProposal>(`fixes/${enc(id)}/proposal`, undefined, { signal }),
  refresh: (id: string) => api.post<Fix>(`fixes/${enc(id)}/refresh`, {}),
  undo: (id: string) => api.post<Fix>(`fixes/${enc(id)}/undo`, {}),
  rules: (projectId: string, signal?: AbortSignal) => api.get<FixRules>(`projects/${enc(projectId)}/fix-rules`, undefined, { signal }),
  setRules: (projectId: string, body: FixRulesInput) => api.put<FixRules>(`projects/${enc(projectId)}/fix-rules`, body),
  deployChecks: (p: { project?: string; finding?: string; limit?: number }, signal?: AbortSignal) => api.get<Page<DeployCheck>>("deploy-checks", p, { signal }),
  checkDeploy: (body: DeployCheckRequest) => api.post<Job>("deploy-checks", body),
};

/** Read when the person is about to open the pull request. */
export function useFixProposal(id: string, enabled: boolean) {
  return useQuery({ queryKey: qk.fixes.proposal(id), queryFn: ({ signal }) => fixEndpoints.proposal(id, signal), enabled, staleTime: 0, gcTime: 0 });
}

export const useRefreshFix = () => useFixChange((id: string) => fixEndpoints.refresh(id));
export const useUndoFix = () => useFixChange((id: string) => fixEndpoints.undo(id));

export function useFixRules(projectId: string | undefined) {
  return useQuery({ queryKey: qk.fixes.rules(projectId ?? ""), queryFn: ({ signal }) => fixEndpoints.rules(projectId!, signal), enabled: !!projectId });
}

export function useSetFixRules() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ projectId, ...body }: FixRulesInput & { projectId: string }) => fixEndpoints.setRules(projectId, body),
    onSuccess: (rules) => {
      qc.setQueryData(qk.fixes.rules(rules.project_id), rules);
      void qc.invalidateQueries({ queryKey: qk.approvals.all() });
    },
  });
}

/** What the checks after a deploy found, newest first. */
export function useDeployChecks(params: { project?: string; finding?: string; limit?: number }, enabled = true) {
  return useQuery({ queryKey: qk.fixes.deployChecks(params), queryFn: ({ signal }) => fixEndpoints.deployChecks(params, signal), enabled });
}

export const useCheckDeploy = () => useMutation({ mutationFn: fixEndpoints.checkDeploy });
