import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Badge, Button, Card, CardHeader, CopyButton, useToast } from "@kestiro/ui";
import { ChevronRight, CircleAlert, CircleCheck, MinusCircle, RefreshCw } from "lucide-react";
import { api, describeError } from "../../api/client";
import { QueryState } from "../../components/States";
import { absoluteTime } from "../../lib/format";

// Types of docs/api/fragments/engines.openapi.yaml (GET /tools, POST /tools/detect). Kept here, not
// in src/api/types.ts, which mirrors the main contract only.

export type ToolPurpose = "binary_analysis" | "fuzzing" | "emulation" | "scanning";

export interface ExternalTool {
  id: string;
  name: string;
  purpose: ToolPurpose;
  licence: string;
  found: boolean;
  version?: string;
  path?: string;
  runs_as: "separate_process";
  install_hint?: string;
  uses?: string;
  min_version?: string;
  too_old?: boolean;
  user_installed_only?: boolean;
  note?: string;
}

export interface ToolList {
  items: ExternalTool[];
  checked_at: string;
}

export const toolsKey = ["tools"] as const;

export function useTools() {
  return useQuery({ queryKey: toolsKey, queryFn: ({ signal }) => api.get<ToolList>("tools", undefined, { signal }) });
}

export function useDetectTools() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api.post<ToolList>("tools/detect"),
    onSuccess: (data) => qc.setQueryData(toolsKey, data),
  });
}

export const purposeWords: Record<ToolPurpose, { title: string; description: string }> = {
  binary_analysis: { title: "Program analysis", description: "Reads compiled programs to find paths from input to risky calls (kestiro binary analyze)." },
  fuzzing: { title: "Fuzzing", description: "Feeds random input to parsers, away from your system; crashes that replay are proven (kestiro fuzz run)." },
  emulation: { title: "Virtual machines", description: "Runs the lab machines kernel fuzzing uses." },
  scanning: { title: "Extra scans", description: "Runs alongside the Kestiro scan with kestiro scan --with; what they find stays unconfirmed until verified." },
};

const purposeOrder: ToolPurpose[] = ["binary_analysis", "fuzzing", "emulation", "scanning"];

function FoundBadge({ t }: { t: ExternalTool }) {
  if (t.found && t.too_old) {
    return (
      <Badge tone="medium" icon={<CircleAlert aria-hidden />}>
        Too old
      </Badge>
    );
  }
  if (t.found) {
    return (
      <Badge tone="success" icon={<CircleCheck aria-hidden />}>
        Found
      </Badge>
    );
  }
  return (
    <Badge tone="outline" icon={<MinusCircle aria-hidden />}>
      Not installed
    </Badge>
  );
}

/** Install notes with their web addresses as real links. Exported for tests. */
export function Linkified({ text }: { text: string }) {
  const parts = text.split(/(https?:\/\/[^\s)]+)/g);
  return (
    <>
      {parts.map((p, i) => {
        if (!/^https?:\/\//.test(p)) return <span key={i}>{p}</span>;
        // Punctuation after an address ends the sentence; it is not part of the link.
        const url = p.replace(/[.,;:]+$/, "");
        return (
          <React.Fragment key={i}>
            <a href={url} target="_blank" rel="noreferrer noopener" className="break-all text-link underline-offset-2 hover:underline">
              {url}
            </a>
            {p.slice(url.length)}
          </React.Fragment>
        );
      })}
    </>
  );
}

function ToolRow({ t }: { t: ExternalTool }) {
  const needsInstall = !t.found || !!t.too_old;
  return (
    <li className="flex flex-col gap-1 border-b border-border-1 py-3 last:border-b-0">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-text">{t.name}</span>
        <FoundBadge t={t} />
        {t.version ? <span className="font-mono text-label text-text-2">{t.version}</span> : null}
      </div>
      {t.uses ? <p className="text-body-sm text-text-2">{t.uses}</p> : null}
      {t.too_old && t.min_version ? <p className="text-label text-text">Kestiro needs {t.min_version} or newer.</p> : null}
      {/* The commands, paths and licence are details: one plain line above, the rest on request. */}
      <details className="group/tool mt-0.5">
        <summary className="inline-flex cursor-pointer list-none items-center gap-1 rounded-control text-label font-medium text-text-2 hover:text-text focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus [&::-webkit-details-marker]:hidden">
          <ChevronRight aria-hidden className="size-3.5 transition-transform duration-fast group-open/tool:rotate-90" />
          {needsInstall ? "How to install" : "Details"}
        </summary>
        <div className="mt-2 flex flex-col gap-1.5 pl-4">
          {needsInstall && t.install_hint ? (
            <p className="text-label text-text">
              <Linkified text={t.install_hint} />
            </p>
          ) : null}
          {!t.found ? (
            <p className="flex flex-wrap items-center gap-1 text-label text-text-2">
              <span>Or tell Kestiro where it is:</span>
              <code className="font-mono">kestiro tools setup {t.id} --path &lt;folder&gt;</code>
              <CopyButton text={`kestiro tools setup ${t.id} --path `} label={`Copy the setup command for ${t.name}`} />
            </p>
          ) : null}
          {t.found && t.path ? (
            <p className="flex min-w-0 items-center gap-1 text-label text-text-2">
              <span className="shrink-0">At</span>
              <span className="truncate font-mono" title={t.path}>
                {t.path}
              </span>
            </p>
          ) : null}
          <p className="flex flex-wrap items-center gap-2 text-label text-text-2">
            <span>Licence</span>
            <Badge tone="neutral">{t.licence}</Badge>
            {t.user_installed_only ? <span>Runs only as a program you installed</span> : null}
          </p>
        </div>
      </details>
    </li>
  );
}

/**
 * Settings → Tools: the external programs deeper analysis can use, whether each was found, its
 * version and licence. Nothing here installs anything; every tool runs as a separate program.
 */
export function ToolsTab() {
  const q = useTools();
  const detect = useDetectTools();
  const toast = useToast();
  const lookAgain = () =>
    detect.mutate(undefined, {
      onSuccess: (d) => toast.show({ tone: "success", title: `Looked again: ${d.items.filter((t) => t.found).length} of ${d.items.length} tools found` }),
      onError: (e) => toast.error(describeError(e).title, { description: describeError(e).detail }),
    });
  return (
    <Card as="section" aria-labelledby="settings-tools">
      <CardHeader
        title={<span id="settings-tools">Tools</span>}
        level={2}
        description="Programs you install yourself for deeper analysis. Kestiro finds them, runs each as a separate program and never ships them."
        actions={
          <Button variant="secondary" size="sm" icon={<RefreshCw aria-hidden />} onClick={lookAgain} loading={detect.isPending} loadingLabel="Looking…">
            Look again
          </Button>
        }
      />
      <QueryState query={q} loadingLabel="Looking for tools" errorTitle="Could not check the tools" loadingVariant="spinner">
        {(data) => (
          <div className="flex flex-col gap-5">
            <p className="text-label text-text-2">
              Checked {absoluteTime(data.checked_at)}. {data.items.filter((t) => t.found && !t.too_old).length} of {data.items.length} ready.
            </p>
            {purposeOrder.map((p) => {
              const tools = data.items.filter((t) => t.purpose === p);
              if (tools.length === 0) return null;
              return (
                <section key={p} aria-labelledby={`tools-${p}`} className="flex flex-col gap-1">
                  <h3 id={`tools-${p}`} className="font-display text-subheading text-text">
                    {purposeWords[p].title}
                  </h3>
                  <p className="text-label text-text-2">{purposeWords[p].description}</p>
                  <ul className="flex flex-col">
                    {tools.map((t) => (
                      <ToolRow key={t.id} t={t} />
                    ))}
                  </ul>
                </section>
              );
            })}
          </div>
        )}
      </QueryState>
    </Card>
  );
}

export default ToolsTab;
