import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../api/client";
import { useCursorList } from "../../api/hooks/paged";
import type { AutomationLevel, ListParams, Page } from "../../api/types";

// Types and hooks of docs/api/fragments/automation.openapi.yaml (skills). Kept here, not in
// src/api/types.ts, which mirrors the main contract only.

export interface InstallSource {
  git?: string;
  commit?: string;
  subdir?: string;
  path?: string;
}

export interface InstalledFrom {
  kind: "builtin" | "git" | "path" | "registry";
  git?: string;
  commit?: string;
  path?: string;
  registry?: string;
  signed_by?: string[];
}

export interface Skill {
  id: string;
  name: string;
  description?: string;
  version: string;
  enabled: boolean;
  builtin: boolean;
  licence?: string;
  tools: string[];
  min_level: AutomationLevel;
  scripts: string[];
  installed_from: InstalledFrom;
  installed_at?: string;
}

export interface SkillDetail extends Skill {
  instructions: string;
  files: string[];
}

export const skillKeys = {
  all: () => ["skills"] as const,
  list: () => ["skills", "list"] as const,
  detail: (id: string) => ["skills", "detail", id] as const,
};

const enc = encodeURIComponent;

export const skillEndpoints = {
  list: (p: ListParams, o: { signal?: AbortSignal }) => api.get<Page<Skill>>("skills", { ...p }, o),
  get: (id: string, o: { signal?: AbortSignal }) => api.get<SkillDetail>(`skills/${enc(id)}`, undefined, o),
  install: (body: InstallSource) => api.post<Skill>("skills", body),
  setEnabled: (id: string, enabled: boolean) => api.patch<Skill>(`skills/${enc(id)}`, { enabled }),
  remove: (id: string) => api.del(`skills/${enc(id)}`),
};

export function useSkills() {
  return useCursorList(skillKeys.list(), (p, o) => skillEndpoints.list(p, o), { limit: 200 } as ListParams);
}

export function useSkill(id: string | undefined) {
  return useQuery({ queryKey: skillKeys.detail(id ?? ""), queryFn: ({ signal }) => skillEndpoints.get(id!, { signal }), enabled: !!id });
}

function useInvalidate() {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ queryKey: skillKeys.all() });
}

export function useInstallSkill() {
  const inv = useInvalidate();
  return useMutation({ mutationFn: skillEndpoints.install, onSuccess: () => void inv() });
}

export function useSetSkillEnabled() {
  const inv = useInvalidate();
  return useMutation({ mutationFn: (v: { id: string; enabled: boolean }) => skillEndpoints.setEnabled(v.id, v.enabled), onSuccess: () => void inv() });
}

export function useRemoveSkill() {
  const inv = useInvalidate();
  return useMutation({ mutationFn: skillEndpoints.remove, onSuccess: () => void inv() });
}

/** "a1b2c3d4e5f6" from a 40-character commit. */
export const shortCommit = (c?: string) => (c ? c.slice(0, 12) : "");

/** Where something was installed from, in plain words. */
export function fromWords(f: InstalledFrom): string {
  if (f.kind === "builtin") return "Comes with Kestiro";
  if (f.kind === "git") return `From ${f.git?.replace(/^https:\/\//, "")} at ${shortCommit(f.commit)}`;
  if (f.kind === "registry") return `From the registry ${f.registry ?? ""}, signature checked`;
  return `From the folder ${f.path ?? ""}`;
}
