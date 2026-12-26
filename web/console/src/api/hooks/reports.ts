import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { endpoints } from "../endpoints";
import { qk } from "../keys";
import type { GenerateReportRequest, ListParams } from "../types";
import { useCursorList } from "./paged";

/** `refetchInterval` lets the list poll while a report is being generated. */
export function useReports(params: ListParams = {}, options: { refetchInterval?: number | false } = {}) {
  return useCursorList(qk.reports.list(params), (p, o) => endpoints.reports.list(p, o), params, options);
}

/** Polls every 2 s until the report is ready or failed. */
export function useReport(id: string | undefined) {
  return useQuery({
    queryKey: qk.reports.detail(id ?? ""),
    queryFn: ({ signal }) => endpoints.reports.get(id!, { signal }),
    enabled: !!id,
    refetchInterval: (q) => (q.state.data && ["queued", "generating"].includes(q.state.data.status) ? 2000 : false),
  });
}

export function useGenerateReport() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: GenerateReportRequest) => endpoints.reports.generate(body),
    onSuccess: (r) => {
      qc.setQueryData(qk.reports.detail(r.id), r);
      void qc.invalidateQueries({ queryKey: qk.reports.all() });
    },
  });
}

/** Downloads the file and saves it with the browser's normal download. */
export function useDownloadReport() {
  return useMutation({
    mutationFn: async ({ id, filename }: { id: string; filename?: string }) => {
      const blob = await endpoints.reports.download(id);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename ?? `kestiro-report-${id}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    },
  });
}
