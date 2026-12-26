import * as React from "react";
import { useSearchParams } from "react-router";
import { Button, EmptyState, GlyphAllClear, PageHeader, ResizablePanes, Select, Tabs, cn, useMediaQuery, usePersistentState, useReducedMotion, useTheme } from "@kestiro/ui";
import { FolderSearch, Map as MapIcon, RotateCcw, ScanSearch } from "lucide-react";
import { pageItems, usePreferences, useProjects, useStatus } from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { count, relativeTime } from "../../lib/format";
import { useCodeMap } from "./api";
import { blockFor, type SizeBy, type TreeNode } from "./buildTree";
import { capWords, mapSummary, toneWords } from "./describe";
import { RepoMap2D } from "./RepoMap2D";
import { HotSpots } from "./HotSpots";
import { SelectionPanel } from "./SelectionPanel";
import { ToneMark } from "./ToneMark";
import { TreeView } from "./TreeView";
import type { CodeMap } from "./types";
import { useComputedMap, useElementSize } from "./useComputedMap";

// three.js and the 3D scene are their own chunk, fetched only when the 3D view opens.
const RepoMap3D = React.lazy(() => import("./RepoMap3D"));

/** WebGL 2 support, and whether it is drawn in software (no graphics card: far too slow for 3D). */
export function webglSupport(): { webgl2: boolean; software: boolean } {
  if (typeof window === "undefined" || typeof WebGL2RenderingContext === "undefined") return { webgl2: false, software: false };
  try {
    const gl = document.createElement("canvas").getContext("webgl2");
    if (!gl) return { webgl2: false, software: false };
    const info = gl.getExtension?.("WEBGL_debug_renderer_info");
    const name = info ? String(gl.getParameter(info.UNMASKED_RENDERER_WEBGL)) : "";
    gl.getExtension?.("WEBGL_lose_context")?.loseContext();
    return { webgl2: true, software: /swiftshader|llvmpipe|softpipe|software|microsoft basic render/i.test(name) };
  } catch {
    return { webgl2: false, software: false };
  }
}

type View = "2d" | "3d";

/** Why 3D is not offered here, or null when it is. */
export function noThreeDReason(opts: { webgl2: boolean; software?: boolean; quality: "off" | "low" | "high"; narrow: boolean }): string | null {
  if (opts.narrow) return "Phones show the flat map.";
  if (!opts.webgl2) return "3D needs WebGL 2, which this browser does not have. The flat map shows the same.";
  if (opts.software) return "This browser draws 3D without the graphics card, which is too slow to use. The flat map shows the same.";
  if (opts.quality === "off") return "3D is turned off in Settings, Appearance. The flat map shows the same.";
  return null;
}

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
        {(data) => <MapView data={data} search={search} setParam={setParam} />}
      </QueryState>
    </>
  );
}

function MapView({ data, search, setParam }: { data: CodeMap; search: URLSearchParams; setParam: (p: Record<string, string | null>) => void }) {
  const { theme: resolved } = useTheme();
  const reduced = useReducedMotion();
  const narrow = !useMediaQuery("(min-width: 640px)");
  const prefs = usePreferences();
  const quality = prefs.data?.quality_3d ?? "low";
  const [gl] = React.useState(webglSupport);
  const [viewPref, setViewPref] = usePersistentState<View>("kestiro.codemap.view", "3d");
  const [failure, setFailure] = React.useState<string | null>(null);
  const reason = failure ?? noThreeDReason({ webgl2: gl.webgl2, software: gl.software, quality, narrow });
  const view: View = reason ? "2d" : viewPref;

  const inventory = data.inventory === "complete" || data.inventory === "truncated";
  const sizeParam = search.get("size");
  const sizeBy: SizeBy = sizeParam === "bytes" && inventory ? "bytes" : "findings";
  const selectedParam = search.get("file");
  const findingParam = search.get("finding");
  const [resetSignal, setResetSignal] = React.useState(0);

  const [boxRef, box] = useElementSize<HTMLDivElement>();
  // The tree sits beside the map only when the page column has room for both.
  const [colRef, col] = useElementSize<HTMLDivElement>();
  const wide = col.width >= 980;
  const state = useComputedMap(data.files, sizeBy, box.width, box.height);
  const map = state.map;
  const index = state.index;
  const drawn = React.useMemo(() => new Set(map?.items.filter((i) => i.leaf).map((i) => i.id) ?? []), [map]);
  const selectedNode: TreeNode | undefined = selectedParam ? index.get(selectedParam) : undefined;
  const selectedBlock = selectedParam ? (blockFor(index, drawn, selectedParam) ?? (index.has(selectedParam) ? selectedParam : null)) : null;

  const select = React.useCallback((id: string) => setParam({ file: id, finding: null }), [setParam]);
  const summary = map ? mapSummary(map.root) : "Map of the project's files";

  const noFindings = data.open_findings === 0 || data.files_with_findings === 0;
  const allClear = noFindings && sizeBy === "findings";

  const title = (() => {
    const withF = `${count(data.files_with_findings)} ${data.files_with_findings === 1 ? "file" : "files"} with open findings`;
    if (data.files_total !== undefined) return `${withF}, out of ${count(data.files_total)} files in the project`;
    return withF;
  })();

  const mapArea = (
    <div className="flex min-w-0 flex-col gap-3">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <Tabs<View>
          variant="segmented"
          aria-label="Map view"
          value={view}
          onValueChange={(v) => setViewPref(v)}
          items={[
            { value: "2d", label: "Flat" },
            { value: "3d", label: "3D", disabled: !!reason },
          ]}
        />
        <Tabs<SizeBy>
          variant="segmented"
          aria-label="Block size"
          value={sizeBy}
          onValueChange={(v) => setParam({ size: v === "bytes" ? "bytes" : null })}
          items={[
            { value: "findings", label: "Size by findings" },
            { value: "bytes", label: "Size by file size", disabled: !inventory },
          ]}
        />
        {view === "3d" ? (
          <Button size="sm" variant="ghost" onClick={() => setResetSignal((n) => n + 1)}>
            <RotateCcw aria-hidden />
            Reset view
          </Button>
        ) : null}
      </div>
      {reason && !narrow ? <p className="text-label text-text-3">{reason}</p> : null}

      <div
        ref={boxRef}
        className={cn("relative overflow-hidden rounded-panel border border-border-1 bg-panel", narrow ? "h-[340px]" : "h-[clamp(420px,62vh,760px)]")}
        data-testid="codemap-canvas"
        data-view={view}
      >
        {allClear ? (
          <div className="flex h-full items-center justify-center">
            <EmptyState
              glyph={<GlyphAllClear />}
              title="No open findings"
              description={inventory ? "No file in this project has an open finding. Size the map by file size to see every file." : "No file in this project has an open finding."}
              action={
                inventory ? (
                  <Button size="sm" onClick={() => setParam({ size: "bytes" })}>
                    Show every file by size
                  </Button>
                ) : undefined
              }
              command="kestiro scan"
            />
          </div>
        ) : map && map.items.length > 0 ? (
          view === "3d" ? (
            <React.Suspense fallback={<SceneLoading />}>
              <RepoMap3D
                map={map}
                index={index}
                selectedId={selectedBlock}
                onSelect={select}
                theme={resolved}
                motion={!reduced}
                quality={quality === "high" ? "high" : "low"}
                resetSignal={resetSignal}
                summary={summary}
                onError={(why) => setFailure(`${why} The flat map shows the same.`)}
              />
            </React.Suspense>
          ) : (
            <RepoMap2D map={map} index={index} selectedId={selectedBlock} onSelect={select} summary={summary} />
          )
        ) : state.pending ? (
          <SceneLoading />
        ) : null}
      </div>
      <Legend sizeBy={sizeBy} />
    </div>
  );

  const tree = map && !allClear ? (
    <div className={cn("flex min-h-0 flex-col rounded-panel border border-border-1 bg-card", narrow ? "" : wide ? "max-h-[clamp(420px,62vh,760px)]" : "max-h-[360px]")}>
      <p className="border-b border-border-1 px-3 py-2 text-label font-medium text-text-2">{sizeBy === "findings" ? "Files with open findings" : "Every file"}</p>
      <div className="min-h-0 flex-1 overflow-y-auto px-1">
        <TreeView
          root={map.root}
          index={index}
          selectedId={selectedParam}
          onSelect={select}
          sizeBy={sizeBy}
          label={sizeBy === "findings" ? "Files with open findings" : "Every file in the project"}
        />
      </div>
    </div>
  ) : null;

  const panel =
    selectedNode && data.project_id ? (
      <SelectionPanel
        projectId={data.project_id}
        node={selectedNode}
        findingId={findingParam}
        onFinding={(id) => setParam({ finding: id })}
        onClose={() => setParam({ file: null, finding: null })}
      />
    ) : null;

  const body = (
    <div ref={colRef} className="flex flex-col gap-4">
      <div className="flex flex-col gap-1">
        <h2 className="text-heading font-medium text-text" data-testid="codemap-title">
          {title}
        </h2>
        <p className="text-body-sm text-text-2">
          {data.inventory === "skipped" || data.inventory === "unavailable"
            ? "Only files with open findings are drawn: the project folder could not be read for the full file list."
            : data.inventory === "truncated"
              ? "The project has more than 50,000 files; files without findings past that are left out."
              : sizeBy === "findings"
                ? "Block size is the number of open findings weighted by severity; files without findings are not drawn."
                : "Block size is the file size; files without open findings are grey."}
          {data.findings_without_file > 0 ? ` ${count(data.findings_without_file)} open ${data.findings_without_file === 1 ? "finding has" : "findings have"} no file and ${data.findings_without_file === 1 ? "is" : "are"} not on the map.` : ""}
          {data.last_scan_at ? ` Last scan ${relativeTime(data.last_scan_at)}.` : ""}
          {map?.aggregated ? " Deep folders are drawn as one block to keep the map fast." : ""}
        </p>
      </div>
      {data.last_scan_at === undefined && data.open_findings === 0 ? (
        <EmptyState icon={<ScanSearch />} title="Not scanned yet" description="Scan this project to see where its problems are." command="kestiro scan" />
      ) : narrow ? (
        <>
          {mapArea}
          {tree}
          {panel ? <div className="rounded-panel border border-border-1 bg-card">{panel}</div> : null}
        </>
      ) : (
        <div className={cn("grid gap-4", wide ? "grid-cols-[minmax(0,1fr)_280px]" : "grid-cols-1")}>
          {mapArea}
          {tree}
        </div>
      )}
    </div>
  );

  if (narrow) return body;
  // Always the same wrapper, so opening the side panel never remounts the map (or rebuilds 3D).
  return (
    <ResizablePanes aside={panel ?? (map && !allClear ? <HotSpots root={map.root} onSelect={select} /> : <div className="p-4 text-body-sm text-text-2">Choose a block to see its findings.</div>)} asideLabel={panel ? "Selected file" : "Where to look first"} storageKey="codemap" defaultFraction={0.3} minPx={340}>
      {body}
    </ResizablePanes>
  );
}

function SceneLoading() {
  return (
    <div className="flex h-full items-center justify-center gap-2 text-body-sm text-text-2" role="status">
      <MapIcon aria-hidden className="size-4" />
      Drawing the map…
    </div>
  );
}

function Legend({ sizeBy }: { sizeBy: SizeBy }) {
  const tones = ["critical", "high", "medium", "lead"] as const;
  return (
    <div className="flex flex-col gap-1.5 text-label text-text-2" aria-label="Legend" role="group">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
        <span className="text-text-3">Colour</span>
        {tones.map((t) => (
          <span key={t} className="flex items-center gap-1.5">
            <ToneMark tone={t} cap="solid" />
            {toneWords[t]}
          </span>
        ))}
        {sizeBy === "bytes" ? (
          <span className="flex items-center gap-1.5">
            <ToneMark tone="none" cap="none" />
            {toneWords.none}
          </span>
        ) : null}
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
        <span className="text-text-3">Top</span>
        {(["solid", "hatched", "outline"] as const).map((c) => (
          <span key={c} className="flex items-center gap-1.5">
            <ToneMark tone="lead" cap={c} />
            {capWords[c]}
          </span>
        ))}
      </div>
    </div>
  );
}
