import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, qk, useRuntimeEvents } from "../../api";
import type { ItemList, Job, Page } from "../../api/types";
import type {
  ExposureMap,
  OutsideTest,
  PostureAccount,
  PostureAccountDetail,
  PostureAccountInput,
  PostureBreachInput,
  PostureData,
  PostureFinding,
  PostureIdentityPage,
  PostureProvider,
  PostureSetup,
  PostureSuppliers,
  SupplierBreach,
} from "./types";

// Hooks of docs/api/fragments/posture.openapi.yaml: connected accounts, the people and programs in
// them, other companies with access, sensitive data and attack paths.

const keys = {
  all: ["posture"] as const,
  accounts: ["posture", "accounts"] as const,
  account: (id: string) => ["posture", "accounts", id] as const,
  setup: (provider: string, q: SetupQuery) => ["posture", "setup", provider, q] as const,
  identities: (show: string, q: string) => ["posture", "identities", show, q] as const,
  suppliers: ["posture", "suppliers"] as const,
  data: ["posture", "data"] as const,
  map: ["posture", "map"] as const,
  finding: (id: string) => ["posture", "findings", id] as const,
};

/** Reads everything on these pages again when an account or a finding changes. */
export function usePostureEvents() {
  const qc = useQueryClient();
  useRuntimeEvents((e) => {
    if (e.kind.startsWith("account.") || e.kind.startsWith("finding.")) void qc.invalidateQueries({ queryKey: keys.all });
  });
}

export function useAccounts() {
  return useQuery({
    queryKey: keys.accounts,
    queryFn: ({ signal }) => api.get<Page<PostureAccount>>("posture/accounts", { limit: 200 }, { signal }),
    refetchInterval: (q) => (q.state.data?.items.some((a) => a.checking) ? 2_000 : 60_000),
  });
}

/** One account with what its last check saw, read again while a check runs. */
export function useAccount(id: string) {
  return useQuery({
    queryKey: keys.account(id),
    queryFn: ({ signal }) => api.get<PostureAccountDetail>(`posture/accounts/${encodeURIComponent(id)}`, undefined, { signal }),
    refetchInterval: (q) => (q.state.data?.account.checking ? 1_500 : false),
  });
}

export interface SetupQuery {
  ref?: string;
  external_id?: string;
  samples?: boolean;
}

export function useSetup(provider: PostureProvider, q: SetupQuery) {
  return useQuery({
    queryKey: keys.setup(provider, q),
    queryFn: ({ signal }) =>
      api.get<PostureSetup>(`posture/setup/${provider}`, { ref: q.ref || undefined, external_id: q.external_id || undefined, samples: q.samples ? "true" : undefined }, { signal }),
    placeholderData: (was) => (was?.provider === provider ? was : undefined),
    staleTime: Infinity,
  });
}

export type IdentityFilter = "all" | "admins" | "no_second_step" | "unused" | "keys" | "agents" | "with_findings";

export function useIdentities(show: IdentityFilter, word: string) {
  return useInfiniteQuery({
    queryKey: keys.identities(show, word),
    queryFn: ({ pageParam, signal }) => api.get<PostureIdentityPage>("posture/identities", { show, q: word || undefined, cursor: pageParam || undefined, limit: 100 }, { signal }),
    initialPageParam: "",
    getNextPageParam: (last) => last.next_cursor || undefined,
    placeholderData: (was) => was,
  });
}

export function useSuppliers() {
  return useQuery({ queryKey: keys.suppliers, queryFn: ({ signal }) => api.get<PostureSuppliers>("posture/suppliers", undefined, { signal }) });
}

export function useSensitiveData() {
  return useQuery({ queryKey: keys.data, queryFn: ({ signal }) => api.get<PostureData>("posture/data", undefined, { signal }) });
}

export function useExposureMap() {
  return useQuery({ queryKey: keys.map, queryFn: ({ signal }) => api.get<ExposureMap>("posture/map", undefined, { signal }) });
}

/** The connected account that a finding is about. */
export function useFindingAccount(id: string) {
  return useQuery({ queryKey: keys.finding(id), queryFn: ({ signal }) => api.get<PostureFinding>(`posture/findings/${encodeURIComponent(id)}`, undefined, { signal }) });
}

function useChange<V, R>(run: (v: V) => Promise<R>) {
  const qc = useQueryClient();
  return useMutation({ mutationFn: run, onSuccess: () => void qc.invalidateQueries({ queryKey: keys.all }) });
}

export function useConnectAccount() {
  return useChange((body: PostureAccountInput) => api.post<PostureAccount>("posture/accounts", body));
}

export function useChangeAccount() {
  return useChange(({ id, ...body }: PostureAccountInput & { id: string }) => api.put<PostureAccount>(`posture/accounts/${encodeURIComponent(id)}`, body));
}

export function useDisconnectAccount() {
  return useChange((id: string) => api.del<void>(`posture/accounts/${encodeURIComponent(id)}`));
}

export function useCheckAccount() {
  return useChange((id: string) => api.post<Job>(`posture/accounts/${encodeURIComponent(id)}/check`));
}

export function useTryFromOutside() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ finding, production }: { finding: string; production: boolean }) =>
      api.post<OutsideTest>(`posture/findings/${encodeURIComponent(finding)}/prove`, { i_own_this_production_system: production }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: keys.all });
      void qc.invalidateQueries({ queryKey: qk.findings.all() });
    },
  });
}

export function useAddBreach() {
  return useChange((body: PostureBreachInput) => api.post<SupplierBreach>("posture/breaches", body));
}

export function useCloseBreach() {
  return useChange((id: string) => api.post<void>(`posture/breaches/${encodeURIComponent(id)}/close`));
}

export function useReadNews() {
  return useChange((_: void) => api.post<ItemList<SupplierBreach>>("posture/breaches/news"));
}

export function useNameSupplier() {
  return useChange((body: { was: string; name: string }) => api.post<PostureSuppliers>("posture/suppliers/names", body));
}
