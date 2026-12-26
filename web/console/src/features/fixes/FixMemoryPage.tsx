import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Badge, Button, Card, ConfirmDialog, EmptyState, Field, PageHeader, Select, StatusPill, useToast } from "@kestiro/ui";
import { Brain } from "lucide-react";
import { api, describeError } from "../../api/client";
import { pageItems, useProjects, useStatus } from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { absoluteTime, count } from "../../lib/format";

interface FixMemoryEntry {
  id: string;
  project_id: string;
  finding: string;
  cwe?: string;
  language?: string;
  summary?: string;
  root_cause?: string;
  patch_summary?: string;
  outcome: "success" | "failure";
  failed_check?: string;
  reuse_success: number;
  reuse_failure: number;
  retired_at?: string | null;
  created_at: string;
}

interface FixMemoryStats {
  entries: number;
  successes: number;
  failures: number;
  retired: number;
  times_reused: number;
  reuses_that_passed: number;
  reuses_that_failed: number;
}

const enc = encodeURIComponent;

/** Fix memory: how earlier findings on this computer were fixed. */
export default function FixMemoryPage() {
  usePageTitle("Fix memory");
  const toast = useToast();
  const qc = useQueryClient();
  const status = useStatus();
  const projects = useProjects();
  const list = pageItems(projects.data);
  const [chosen, setChosen] = React.useState<string | null>(null);
  const pid = chosen ?? status.data?.project?.id ?? list[0]?.id ?? "";
  const [outcome, setOutcome] = React.useState("");
  const [forgetting, setForgetting] = React.useState<FixMemoryEntry | null>(null);

  const stats = useQuery({
    queryKey: ["fix-memory", "stats", pid],
    queryFn: ({ signal }) => api.get<FixMemoryStats>("fix-memory/stats", pid ? { project_id: pid } : undefined, { signal }),
  });
  const entries = useQuery({
    queryKey: ["fix-memory", "list", pid, outcome],
    queryFn: ({ signal }) =>
      api.get<{ items: FixMemoryEntry[] }>("fix-memory", { project_id: pid || undefined, outcome: outcome || undefined, include_retired: "true" }, { signal }),
  });

  const forget = useMutation({
    mutationFn: (id: string) => api.del(`fix-memory/${enc(id)}`),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["fix-memory"] }),
  });

  const doForget = async () => {
    if (!forgetting) return;
    try {
      await forget.mutateAsync(forgetting.id);
      toast.show({ title: "Forgot that fix", description: "Kestiro will not use it as an example for the next similar finding." });
      setForgetting(null);
    } catch (e) {
      const d = describeError(e);
      toast.show({ tone: "error", title: d.title, description: d.detail });
    }
  };

  return (
    <>
      <PageHeader
        title="Fix memory"
        description="How earlier findings on this computer were fixed. When a similar finding is fixed, the best earlier fixes that passed every check are shown as reference. Secrets were removed when each entry was stored. Nothing here is sent to Kestiro Cloud."
      />
      <div className="mb-4 flex flex-wrap items-end gap-3">
        <Field label="Project">
          <Select
            aria-label="Project"
            options={list.map((p) => ({ value: p.id, label: p.name }))}
            value={pid || null}
            onValueChange={(v) => setChosen(v ?? "")}
            placeholder="Choose a project"
          />
        </Field>
        <Field label="Outcome">
          <Select
            aria-label="Outcome"
            options={[
              { value: "", label: "Every outcome" },
              { value: "success", label: "Passed every check" },
              { value: "failure", label: "Stopped at a check" },
            ]}
            value={outcome}
            onValueChange={(v) => setOutcome(v ?? "")}
          />
        </Field>
      </div>
      {stats.data ? (
        <p className="mb-4 text-body-sm text-text-2">
          {count(stats.data.entries)} stored, {count(stats.data.successes)} passed every check, {count(stats.data.failures)} stopped at a check, reused{" "}
          {count(stats.data.times_reused)} times.
        </p>
      ) : null}
      <QueryState
        query={entries}
        loadingLabel="Loading fix memory"
        errorTitle="Could not load fix memory"
        isEmpty={(d) => (d.items?.length ?? 0) === 0}
        empty={
          <EmptyState
            icon={<Brain />}
            title="Nothing stored yet"
            description="After a fix passes every check, Kestiro keeps a redacted summary here so the next similar finding can use it. Fix a finding from this console, or run kestiro fix from the terminal."
          />
        }
      >
        {(d) => (
          <ul className="flex flex-col gap-3">
            {d.items.map((e) => (
              <li key={e.id}>
                <Card>
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0">
                      <p className="text-body font-medium text-text">{e.summary || e.finding || e.id}</p>
                      <p className="mt-1 text-body-sm text-text-2">
                        {e.finding}
                        {e.cwe ? ` · ${e.cwe}` : ""}
                        {e.language ? ` · ${e.language}` : ""}
                        {` · ${absoluteTime(e.created_at)}`}
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      {e.outcome === "success" ? <StatusPill status="done">Passed every check</StatusPill> : <StatusPill status="failed">Stopped at a check</StatusPill>}
                      {e.retired_at ? <Badge>Retired</Badge> : null}
                    </div>
                  </div>
                  {e.root_cause ? <p className="mt-3 text-body-sm text-text">{e.root_cause}</p> : null}
                  {e.patch_summary ? <p className="mt-2 text-body-sm text-text-2">{e.patch_summary}</p> : null}
                  {e.failed_check ? <p className="mt-2 text-body-sm text-text-2">Stopped at: {e.failed_check}</p> : null}
                  <p className="mt-2 text-body-sm text-text-2">
                    Reused {count(e.reuse_success + e.reuse_failure)} times, {count(e.reuse_success)} of those passed every check.
                  </p>
                  <div className="mt-3">
                    <Button variant="secondary" onClick={() => setForgetting(e)}>
                      Forget this fix
                    </Button>
                  </div>
                </Card>
              </li>
            ))}
          </ul>
        )}
      </QueryState>
      <ConfirmDialog
        open={!!forgetting}
        onOpenChange={(o) => !o && setForgetting(null)}
        title="Forget this fix?"
        description="Kestiro will not use it as an example for the next similar finding. The finding and its fix stay."
        confirmLabel="Forget this fix"
        tone="danger"
        onConfirm={doForget}
      />
    </>
  );
}
