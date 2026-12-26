import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, isApiError } from "../../../api/client";
import { applyEvent, isActive, type RunState } from "./reduce";
import { followMission } from "./stream";
import type { Connector, Mission, MissionDetail, MissionTurn, Page, ProjectFiles, RunLocation, StartMissionRequest, ThreadContextItem, ToolCall } from "./types";

const enc = encodeURIComponent;

/** The server answered 404: the thread does not exist. */
export const isNotFound = (e: unknown) => isApiError(e) && e.kind === "not_found";

export const missionsApi = {
  list: (q: { status?: string; project_id?: string } = {}, o?: { signal?: AbortSignal }) =>
    api.get<Page<Mission>>("threads", { limit: 100, ...q }, o),
  get: (id: string, o?: { signal?: AbortSignal }) => api.get<MissionDetail>(`threads/${enc(id)}`, undefined, o),
  toolCalls: (id: string, o?: { signal?: AbortSignal }) => api.get<Page<ToolCall>>(`threads/${enc(id)}/tool-calls`, { limit: 200 }, o),
  start: (body: StartMissionRequest) => api.post<Mission>("threads", body, { timeoutMs: 120_000 }),
  send: (id: string, text: string, context?: ThreadContextItem[]) =>
    api.post<MissionTurn>(`threads/${enc(id)}/messages`, context?.length ? { text, context } : { text }),
  stop: (id: string) => api.post<Mission>(`threads/${enc(id)}/stop`),
  retry: (id: string) => api.post<Mission>(`threads/${enc(id)}/retry`),
  locations: (projectId: string | undefined, o?: { signal?: AbortSignal }) =>
    api.get<{ items: RunLocation[] }>("threads/locations", projectId ? { project_id: projectId } : undefined, o),
  files: (projectId: string, q: string, o?: { signal?: AbortSignal }) =>
    api.get<ProjectFiles>(`projects/${enc(projectId)}/files`, { q: q || undefined, limit: 8 }, o),
  fork: (id: string, turnNo: number) => api.post<Mission>(`threads/${enc(id)}/fork`, { turn_no: turnNo }, { timeoutMs: 120_000 }),
};

export const missionKeys = {
  all: ["missions"] as const,
  list: (q: object) => ["missions", "list", q] as const,
  detail: (id: string) => ["missions", "detail", id] as const,
  calls: (id: string) => ["missions", "calls", id] as const,
  locations: (projectId: string | undefined) => ["missions", "locations", projectId ?? ""] as const,
};

/** Where a thread for the project can run, with the reason when a place cannot. */
export function useRunLocations(projectId: string | undefined) {
  return useQuery({
    queryKey: missionKeys.locations(projectId),
    queryFn: ({ signal }) => missionsApi.locations(projectId, { signal }),
    staleTime: 30_000,
  });
}

/** Start a new thread from an earlier point of this one (a checkpoint). */
export function useForkThread(id: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (turnNo: number) => missionsApi.fork(id, turnNo),
    onSuccess: () => void qc.invalidateQueries({ queryKey: missionKeys.all }),
  });
}

export function useMissions(q: { status?: string; project_id?: string } = {}) {
  return useQuery({
    queryKey: missionKeys.list(q),
    queryFn: ({ signal }) => missionsApi.list(q, { signal }),
    refetchInterval: (query) => (query.state.data?.items.some((m) => isActive(m.status)) ? 3_000 : 20_000),
  });
}

export function useStartMission() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: StartMissionRequest) => missionsApi.start(body),
    onSuccess: () => void qc.invalidateQueries({ queryKey: missionKeys.all }),
  });
}

export function useMissionActions(id: string) {
  const qc = useQueryClient();
  const refresh = () => void qc.invalidateQueries({ queryKey: missionKeys.all });
  return {
    send: useMutation({ mutationFn: (v: { text: string; context?: ThreadContextItem[] }) => missionsApi.send(id, v.text, v.context), onSuccess: refresh }),
    stop: useMutation({ mutationFn: () => missionsApi.stop(id), onSuccess: refresh }),
    retry: useMutation({ mutationFn: () => missionsApi.retry(id), onSuccess: refresh }),
  };
}

/**
 * The run view's state: the snapshot (GET /missions/{id} and its tool calls), then every event
 * from the stream applied on top. When a turn starts again (a follow-up or a retry) the stream is
 * opened again from the last applied event.
 */
export function useMissionRun(id: string) {
  const qc = useQueryClient();
  const detail = useQuery({
    queryKey: missionKeys.detail(id),
    queryFn: ({ signal }) => missionsApi.get(id, { signal }),
    // A thread that does not exist will not appear by asking again: no retries, and once the server
    // said 404 the query stays off (no refetch on focus, remount, an event or an invalidation).
    retry: (n, e) => !isNotFound(e) && n < 2,
    enabled: (q) => !isNotFound(q.state.error),
  });
  const missing = isNotFound(detail.error);
  // Only a thread that exists has actions to list: ask once its detail loaded.
  const calls = useQuery({ queryKey: missionKeys.calls(id), queryFn: ({ signal }) => missionsApi.toolCalls(id, { signal }), enabled: detail.isSuccess && !missing });
  const [state, setState] = React.useState<RunState | null>(null);
  const [conn, setConn] = React.useState<"open" | "reconnecting" | "ended" | "idle">("idle");
  const [epoch, setEpoch] = React.useState(0);

  // Seed (or re-seed) from the snapshot.
  React.useEffect(() => {
    if (!detail.data || !calls.data) return;
    setState((cur) => {
      if (cur && cur.detail.id === detail.data.id && cur.detail.last_seq > detail.data.last_seq) return cur;
      return { detail: detail.data, calls: calls.data.items, notices: cur?.detail.id === detail.data.id ? cur.notices : [] };
    });
  }, [detail.data, calls.data]);

  const active = state ? isActive(state.detail.status) : false;
  const seeded = state != null;
  const startSeq = React.useRef(0);
  if (state) startSeq.current = state.detail.last_seq;

  React.useEffect(() => {
    if (!seeded || !active) return;
    const stop = followMission({
      missionId: id,
      afterSeq: startSeq.current,
      onEvent: (ev) => setState((cur) => (cur ? applyEvent(cur, ev) : cur)),
      onState: (s) => {
        setConn(s);
        if (s === "ended") {
          void qc.invalidateQueries({ queryKey: missionKeys.all });
        }
      },
    });
    return stop;
    // A new epoch (after a follow-up or retry) opens the stream again.
  }, [id, seeded, active, epoch, qc]);

  const restart = React.useCallback(() => {
    setState((cur) => (cur ? { ...cur, detail: { ...cur.detail, status: "queued" } } : cur));
    setEpoch((n) => n + 1);
  }, []);

  return { detail, calls, state, conn, restart };
}

/** Connected connectors a thread can have attached (automation fragment, GET /connectors). */
export function useConnectors() {
  return useQuery({
    queryKey: ["connectors", "list"],
    queryFn: ({ signal }) => api.get<{ items: Connector[] }>("connectors", undefined, { signal }),
    staleTime: 30_000,
  });
}

/** Files of the project whose path matches what follows @ in the composer (paths only). */
export function useProjectFiles(projectId: string | undefined, q: string | null) {
  return useQuery({
    queryKey: ["missions", "files", projectId ?? "", q ?? ""],
    queryFn: ({ signal }) => missionsApi.files(projectId!, q ?? "", { signal }),
    enabled: !!projectId && q !== null,
    staleTime: 15_000,
    placeholderData: (prev) => prev,
  });
}
