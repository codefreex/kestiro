import * as React from "react";
import { useSearchParams } from "react-router";
import { EmptyState, PageHeader, Select } from "@kestiro/ui";
import { FolderSearch } from "lucide-react";
import { pageItems, usePreferences, useProjects, useStatus } from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { useCodeMap } from "./api";
import { MapView } from "./MapView";
import { SelectionPanel } from "./SelectionPanel";

export { noThreeDReason, webglSupport } from "./MapView";

/**
 * Code map (redesign spec 6): where in the code the open findings are, and how bad. Each block is
 * a real file; size is finding weight or file size, colour the most serious proof, and the cap
 * shape backs up the colour. 2D and 3D share one layout; the tree view is the keyboard and
 * screen-reader equivalent and is always on screen.
 */
export default function CodeMapPage() {
  usePageTitle("Code map");
  const [search, setSearch] = useSearchParams();
  const status = useStatus();
  const projects = useProjects({ limit: 200 });
  const list = pageItems(projects.data);
  const projectId = search.get("project") ?? status.data?.project?.id ?? list[0]?.id;
  const q = useCodeMap(projectId);
  const quality = usePreferences().data?.quality_3d ?? "low";

  const setParam = React.useCallback(
    (patch: Record<string, string | null>) =>
      setSearch(
        (sp) => {
          const n = new URLSearchParams(sp);
          for (const [k, v] of Object.entries(patch)) {
            if (v === null || v === "") n.delete(k);
            else n.set(k, v);
          }
          return n;
        },
        { replace: true },
      ),
    [setSearch],
  );

  const header = (
    <PageHeader
      title="Code map"
      description="Where in your code the open findings are, and how serious they are. Every block is a real file."
      actions={
        list.length > 1 && projectId ? (
          <Select
            aria-label="Project"
            value={projectId}
            onValueChange={(v) => v && setParam({ project: v, file: null, finding: null })}
            options={list.map((p) => ({ value: p.id, label: p.name }))}
          />
        ) : null
      }
    />
  );

  if (!projectId && !status.isPending && !projects.isPending) {
    return (
      <>
        {header}
        <EmptyState
          icon={<FolderSearch />}
          title="No project yet"
          description="Add a project and scan it. The map then shows which files have problems."
          command="kestiro init"
        />
      </>
    );
  }

  return (
    <>
      {header}
      <QueryState query={q} loadingLabel="Reading the project's files" errorTitle="Could not load the code map" what="the code map">
        {(data) => <MapView data={data} search={search} setParam={setParam} quality={quality} panel={(p) => <SelectionPanel projectId={data.project_id} {...p} />} />}
      </QueryState>
    </>
  );
}
