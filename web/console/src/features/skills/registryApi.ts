import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../api/client";
import { skillKeys, type Skill } from "./api";

// Types and hooks of docs/api/fragments/automation.openapi.yaml: signed registries.

export interface Registry {
  name: string;
  location: string;
  official: boolean;
  keys: string[];
  need: number;
  /** False while too few keys are known to install anything. */
  ready: boolean;
  checked_at?: string;
}

export interface RegistryItem {
  kind: string;
  id: string;
  name: string;
  description: string;
  version: string;
  licence?: string;
  tools: string[];
  min_level?: string;
  digest: string;
  installed?: string;
  up_to_date: boolean;
  /** Why it cannot be installed here. */
  blocked?: string;
}

export interface RegistryItems {
  signed_by: string[];
  expires_at: string;
  items: RegistryItem[];
  withdrawn: { id: string; reason: string }[];
}

export interface RegistryReview {
  item: RegistryItem;
  signed_by: string[];
  text: string;
  scripts: string[];
  new_tools: string[];
  changes: { path: string; state: string }[];
}

const enc = encodeURIComponent;
const base = "skill-registries";

export const registryKeys = {
  all: () => ["skill-registries"] as const,
  list: () => ["skill-registries", "list"] as const,
  items: (name: string) => ["skill-registries", "items", name] as const,
  review: (name: string, it: RegistryItem) => ["skill-registries", "review", name, it.kind, it.id, it.version] as const,
};

export const registryEndpoints = {
  list: (o: { signal?: AbortSignal }) => api.get<{ items: Registry[] }>(base, undefined, o),
  add: (body: { name: string; location: string; keys: string[]; need?: number }) => api.post<Registry>(base, body),
  remove: (name: string) => api.del(`${base}/${enc(name)}`),
  items: (name: string, o: { signal?: AbortSignal }) => api.get<RegistryItems>(`${base}/${enc(name)}/items`, undefined, o),
  review: (name: string, it: RegistryItem, o: { signal?: AbortSignal }) =>
    api.get<RegistryReview>(`${base}/${enc(name)}/items/${enc(it.kind)}/${enc(it.id)}`, { version: it.version }, o),
  install: ({ registry, ...body }: { registry: string; kind: string; id: string; version: string; digest: string }) =>
    api.post<{ item: RegistryItem; signed_by: string[]; skill?: Skill }>(`${base}/${enc(registry)}/install`, body),
};

export function useRegistries() {
  return useQuery({ queryKey: registryKeys.list(), queryFn: ({ signal }) => registryEndpoints.list({ signal }) });
}

export function useRegistryItems(name: string | undefined) {
  return useQuery({ queryKey: registryKeys.items(name ?? ""), queryFn: ({ signal }) => registryEndpoints.items(name!, { signal }), enabled: !!name, retry: false });
}

export function useRegistryReview(name: string, it: RegistryItem) {
  return useQuery({ queryKey: registryKeys.review(name, it), queryFn: ({ signal }) => registryEndpoints.review(name, it, { signal }), retry: false, staleTime: 0, gcTime: 0 });
}

export function useRegistryAction<A, R>(fn: (a: A) => Promise<R>) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: registryKeys.all() });
      void qc.invalidateQueries({ queryKey: skillKeys.all() });
    },
  });
}
