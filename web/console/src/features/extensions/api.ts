import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../api/client";
import { useCursorList } from "../../api/hooks/paged";
import type { ListParams, Page } from "../../api/types";
import type { InstallSource, InstalledFrom } from "../skills/api";

// Types and hooks of docs/api/fragments/automation.openapi.yaml (extensions and connectors).

export type Review = "unreviewed" | "approved" | "changed";
export type ToolState = "approved" | "new" | "changed";

export interface Extension {
  id: string;
  name: string;
  kind: "mcp_server" | "tool_pack";
  description?: string;
  version: string;
  licence?: string;
  enabled: boolean;
  review: Review;
  tool_count: number;
  installed_from: InstalledFrom;
  installed_at?: string;
}

export interface ExtensionTool {
  server: string;
  name: string;
  description?: string;
  hash: string;
  state: ToolState;
}

export interface Capabilities {
  servers: string[];
  commands: string[];
  remote: string[];
  credentials: string[];
  network: string[];
  filesystem: "none" | "read_project";
}

export interface ExtensionDetail extends Extension {
  tools: ExtensionTool[];
  tools_digest: string;
  capabilities: Capabilities;
  files: string[];
  approved_by?: string;
  approved_at?: string;
}

export interface ExtensionDiff {
  from: string;
  to: string;
  added_tools: string[];
  removed_tools: string[];
  changed_tools: string[];
  new_credentials: string[];
  new_network: string[];
  new_commands: string[];
}

export type ConnectorCategoryId =
  | "code_host"
  | "issue_tracker"
  | "chat"
  | "cloud"
  | "secrets_identity"
  | "observability"
  | "database"
  | "ai_models"
  | "security_tools"
  | "sites_shops";

export interface ConnectorTool {
  name: string;
  description: string;
  write: boolean;
}

export interface Connector {
  id: string;
  name: string;
  category: ConnectorCategoryId;
  category_name: string;
  icon?: string;
  state: "connected" | "available" | "needs_approval";
  requested_by: string[];
  callable: boolean;
  tools: ConnectorTool[];
  runs_on: "this_computer"[];
  shares_model_key?: boolean;
  connected: boolean;
  needs_url: boolean;
  token_help: string;
  account?: string;
  base_url?: string;
  checked_at?: string;
}

export interface ConnectorCategory {
  id: ConnectorCategoryId;
  name: string;
}

export const extKeys = {
  all: () => ["extensions"] as const,
  list: () => ["extensions", "list"] as const,
  detail: (id: string) => ["extensions", "detail", id] as const,
  connectors: () => ["connectors"] as const,
};

const enc = encodeURIComponent;

export const extEndpoints = {
  list: (p: ListParams, o: { signal?: AbortSignal }) => api.get<Page<Extension>>("extensions", { ...p }, o),
  get: (id: string, o: { signal?: AbortSignal }) => api.get<ExtensionDetail>(`extensions/${enc(id)}`, undefined, o),
  install: (body: InstallSource) => api.post<Extension>("extensions", body),
  setEnabled: (id: string, enabled: boolean) => api.patch<Extension>(`extensions/${enc(id)}`, { enabled }),
  approve: (id: string, digest: string) => api.post<ExtensionDetail>(`extensions/${enc(id)}/approve`, { tools_digest: digest }),
  update: (id: string, commit: string) => api.post<{ extension: ExtensionDetail; diff: ExtensionDiff }>(`extensions/${enc(id)}/update`, { commit }),
  check: (id: string) => api.post<ExtensionDetail>(`extensions/${enc(id)}/check`),
  remove: (id: string) => api.del(`extensions/${enc(id)}`),
  connectors: (o: { signal?: AbortSignal }) => api.get<{ items: Connector[]; categories: ConnectorCategory[] }>("connectors", undefined, o),
  connect: (id: string, token: string, baseURL?: string) => api.post<Connector>(`connectors/${enc(id)}/connect`, { token, base_url: baseURL || undefined }),
  disconnect: (id: string) => api.post<Connector>(`connectors/${enc(id)}/disconnect`),
};

export function useExtensions() {
  return useCursorList(extKeys.list(), (p, o) => extEndpoints.list(p, o), { limit: 200 } as ListParams);
}

export function useExtension(id: string | undefined) {
  return useQuery({ queryKey: extKeys.detail(id ?? ""), queryFn: ({ signal }) => extEndpoints.get(id!, { signal }), enabled: !!id });
}

export function useConnectors() {
  return useQuery({ queryKey: extKeys.connectors(), queryFn: ({ signal }) => extEndpoints.connectors({ signal }) });
}

function useInvalidate() {
  const qc = useQueryClient();
  return () => {
    void qc.invalidateQueries({ queryKey: extKeys.all() });
    void qc.invalidateQueries({ queryKey: extKeys.connectors() });
    void qc.invalidateQueries({ queryKey: ["scheduled-jobs"] });
  };
}

export function useExtensionAction<A, R>(fn: (a: A) => Promise<R>) {
  const inv = useInvalidate();
  return useMutation({ mutationFn: fn, onSuccess: () => inv() });
}

export const reviewWords: Record<Review, { label: string; tone: "neutral" | "success" | "critical" }> = {
  unreviewed: { label: "Not approved yet", tone: "neutral" },
  approved: { label: "Approved", tone: "success" },
  changed: { label: "Changed, blocked", tone: "critical" },
};

export const toolStateWords: Record<ToolState, string> = { approved: "Approved", new: "New", changed: "Changed since approval" };

