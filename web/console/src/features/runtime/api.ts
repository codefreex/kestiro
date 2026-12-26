import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, confirmWithDevice } from "../../api";
import type { ISODate, ItemList } from "../../api/types";

// Types and hooks of docs/api/fragments/protection.openapi.yaml (protection layers and connected
// apps). Kept here, not in src/api/types.ts, which mirrors the main contract only.

export type ProtectionMode = "monitor" | "block" | "off";
export type LayerId = "edge" | "app" | "host" | "agents" | "packages";
export type CallKind = "sql" | "shell" | "file" | "web" | "deserialize" | "template";

export interface ProtectionChoice {
  id: string;
  label: string;
}

export interface ProtectionRunning {
  layer: string;
  instance: string;
  about: string;
  started_at: ISODate;
  seen_at: ISODate;
  stats?: Record<string, unknown>;
}

/** One place where Kestiro protects a running system. */
export interface ProtectionLayer {
  id: LayerId;
  name: string;
  about: string;
  mode: ProtectionMode;
  mode_label: string;
  modes: ProtectionChoice[];
  when_away: string;
  when_away_label: string;
  when_away_choices: ProtectionChoice[];
  start: string;
  /** Something a person must know before they change this layer. */
  note?: string;
  running: ProtectionRunning[];
}

export interface ProtectionSetup {
  id: string;
  name: string;
  works_with: string[];
  install: string;
  code: string;
  watches: string[];
}

export interface ProtectedApp {
  id: string;
  name: string;
  kind: "app" | "logs";
  mode?: ProtectionMode;
  created_at: ISODate;
  created_by?: string;
  running: boolean;
  seen_at?: ISODate;
  library?: string;
  program?: string;
  requests: number;
  calls: number;
  blocked: number;
  micros_per_request: number;
}

export interface ProtectedAppList {
  items: ProtectedApp[];
  setups: ProtectionSetup[];
}

/** The key is in this answer only. */
export interface AddedProtectedApp {
  app: ProtectedApp;
  url: string;
  key: string;
  setup?: ProtectionSetup;
}

/** An empty mode follows the layer. */
export interface CallMode {
  call: CallKind;
  label: string;
  mode: ProtectionMode | "";
}

export interface RouteProtection {
  path: string;
  method?: string;
  mode: ProtectionMode | "";
  calls: CallMode[];
}

export interface ProtectionModes {
  mode: ProtectionMode;
  calls: CallMode[];
  routes: RouteProtection[];
}

export interface ModeChange {
  path?: string;
  method?: string;
  call?: CallKind;
  mode: ProtectionMode | "";
  reason?: string;
}

const keys = {
  all: ["protection"] as const,
  layers: ["protection", "layers"] as const,
  apps: ["protection", "apps"] as const,
  modes: ["protection", "modes"] as const,
};

export function useProtectionLayers() {
  return useQuery({ queryKey: keys.layers, queryFn: ({ signal }) => api.get<ItemList<ProtectionLayer>>("protection/layers", undefined, { signal }), refetchInterval: 15_000 });
}

export function useProtectedApps() {
  return useQuery({ queryKey: keys.apps, queryFn: ({ signal }) => api.get<ProtectedAppList>("protection/apps", undefined, { signal }), refetchInterval: 15_000 });
}

export function useProtectionModes() {
  return useQuery({ queryKey: keys.modes, queryFn: ({ signal }) => api.get<ProtectionModes>("protection/modes", undefined, { signal }) });
}

function useProtectionChange<V, R>(run: (v: V) => Promise<R>) {
  const qc = useQueryClient();
  return useMutation({ mutationFn: run, onSuccess: () => void qc.invalidateQueries({ queryKey: keys.all }) });
}

export function useSetLayer() {
  return useProtectionChange(({ id, ...body }: { id: LayerId; mode?: string; when_away?: string; reason?: string }) =>
    confirmWithDevice((approval_id) => api.put<ProtectionLayer>(`protection/layers/${id}`, { ...body, approval_id })),
  );
}

export function useSetMode() {
  return useProtectionChange((body: ModeChange) => confirmWithDevice((approval_id) => api.put<ProtectionModes>("protection/modes", { ...body, approval_id })));
}

export function useSetAppMode() {
  return useProtectionChange(({ id, ...body }: { id: string; mode: ProtectionMode | ""; reason?: string }) =>
    confirmWithDevice((approval_id) => api.patch<ProtectedApp>(`protection/apps/${encodeURIComponent(id)}`, { ...body, approval_id })),
  );
}

export function useAddApp() {
  return useProtectionChange((body: { name: string; kind: "app" | "logs"; language?: string }) => api.post<AddedProtectedApp>("protection/apps", body));
}

export function useRemoveApp() {
  return useProtectionChange((id: string) => api.post<ProtectedApp>(`protection/apps/${encodeURIComponent(id)}/remove`, {}));
}

const strength: Record<string, number> = { off: 0, monitor: 1, block: 2 };
const awayStrength: Record<string, number> = { monitor: 0, keep: 1, block_changes: 2, block: 3 };

/** True when going from one mode to another protects less. The server decides; this only asks for the reason up front. */
export const isWeaker = (from: string, to: string) => (strength[to] ?? 0) < (strength[from] ?? 0);
export const isWeakerAway = (from: string, to: string) => (awayStrength[to] ?? 0) < (awayStrength[from] ?? 0);
