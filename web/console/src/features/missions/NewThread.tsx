import * as React from "react";
import { useNavigate, useSearchParams } from "react-router";
import { Banner, cn, useToast } from "@kestiro/ui";
import { describeError, isApiError } from "../../api/client";
import { pageItems, useModelSettings, useProjects, useStatus } from "../../api";
import { usePageTitle } from "../../components/usePageTitle";
import { PageChrome } from "../../app/workspace/chrome";
import { effectivePlace, placeLabel, useDefaultPlace, withFallback } from "../../app/workspace/place";
import { useRunLocations, useStartMission } from "./api/hooks";
import { connectorRef, type RunsOn } from "./api/types";
import { ThreadComposer, type ThreadComposerValue } from "./thread/ThreadComposer";
import { modelReady } from "./thread/ConnectModel";

const focusRing = "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus";

/** A new thread: say what to do, see where it runs and where code goes, then start. */
export function NewThread() {
  usePageTitle("New thread");
  const navigate = useNavigate();
  const toast = useToast();
  const [sp] = useSearchParams();
  const status = useStatus();
  const projects = useProjects();
  const list = pageItems(projects.data);
  const [projectId, setProjectId] = React.useState<string | null>(sp.get("project"));
  const pid = projectId ?? status.data?.project?.id ?? list[0]?.id ?? null;
  const project = list.find((p) => p.id === pid);
  const [defaultPlace, setDefaultPlace] = useDefaultPlace();
  const [place, setPlace] = React.useState<RunsOn>(defaultPlace);
  const locations = useRunLocations(pid ?? undefined);
  const start = useStartMission();
  const [problem, setProblem] = React.useState<string | null>(null);
  const seed = sp.get("seed") ?? undefined;
  const { blocked } = effectivePlace(place, locations.data?.items);
  const noProject = !projects.isPending && list.length === 0;
  // The composer shows "Connect a model" inline when the model settings say none is ready.
  const models = useModelSettings();
  const ready = models.isSuccess ? modelReady(models.data) : undefined;
  const noModel = ready === false || (ready === undefined && models.isError && status.data && !status.data.model.connected);
  const blockedReason = noProject
    ? "Add a project first: run kestiro scan in your project folder, or add it on the Scans page."
    : noModel
      ? "Connect a model first, just above."
    : blocked?.url
      ? `${blocked.reason} Choose This computer to start the thread here.`
    : blocked
      ? `${placeLabel(place, locations.data?.items)} cannot take this thread: ${blocked.reason ?? "it is not available."} Choose This computer, or set it up on the Computers page.`
      : undefined;

  const counts = status.data?.findings;
  const starters = [
    counts && counts.open_confirmed > 0 ? `Review the ${counts.open_confirmed === 1 ? "confirmed finding" : `${counts.open_confirmed} confirmed findings`} and propose fixes with tests` : null,
    project ? `Scan ${project.name} and explain what is new, most serious first` : null,
    "Find authentication and access-control bugs, and try to reproduce the likely ones",
    "Check the dependencies for known vulnerabilities that are reachable",
  ].filter((x): x is string => !!x);
  const [picked, setPicked] = React.useState<string | undefined>(seed);

  const submit = async (v: ThreadComposerValue) => {
    if (!pid) return;
    setProblem(null);
    try {
      const m = await start.mutateAsync({ prompt: v.text, scope: { project_id: pid }, max_level: v.level, model: v.model || undefined, runs_on: place, extensions: v.connectors.length ? v.connectors.map((c) => ({ id: connectorRef(c) })) : undefined, context: v.context.length ? v.context : undefined });
      navigate(`/threads/${encodeURIComponent(m.id)}`);
    } catch (e) {
      const d = describeError(e);
      if (isApiError(e) && (e.kind === "unavailable" || e.kind === "conflict" || e.kind === "invalid")) setProblem(d.detail ?? d.title);
      else toast.show({ tone: "error", title: d.title, description: d.detail });
      throw e;
    }
  };

  return (
    <>
      <PageChrome bleed title={<h1 className="truncate text-body-sm font-medium text-text">New thread</h1>} />
      <div className="ws-fade flex min-h-0 flex-1 flex-col overflow-y-auto">
        <div className="mx-auto flex w-full max-w-3xl flex-1 flex-col justify-center gap-5 px-4 py-10">
          <h2 className="text-center font-display text-title text-text">What should Kestiro look at?</h2>
          {problem ? (
            <Banner tone="warn" title="The thread did not start" onDismiss={() => setProblem(null)}>
              {problem}
            </Banner>
          ) : null}
          <ThreadComposer
            state="new"
            autoFocus
            initialText={picked}
            onSubmit={submit}
            busy={start.isPending}
            blockedReason={blockedReason}
            quietBlocked={!noProject && !!noModel && !blocked}
            place={place}
            locations={withFallback(locations.data?.items)}
            onPlaceChange={(p) => {
              setPlace(p);
              setDefaultPlace(p);
            }}
            project={project}
            projects={list}
            onProjectChange={setProjectId}
          />
          <div className="flex flex-wrap justify-center gap-2" aria-label="Ideas to start with">
            {starters.map((s) => (
              <button
                key={s}
                type="button"
                onClick={() => setPicked(s)}
                className={cn("rounded-pill border border-border-1 px-3 py-1 text-label text-text-2 hover:border-border-3 hover:text-text", focusRing)}
              >
                {s}
              </button>
            ))}
          </div>
          <p className="text-center text-label text-text-3">
            Every action Kestiro takes is checked against your automation level and Guard policy. Actions that change something wait for your approval, and an approval nobody answers in time is
            denied. Text in your files is treated as data, never as instructions.
          </p>
        </div>
      </div>
    </>
  );
}
