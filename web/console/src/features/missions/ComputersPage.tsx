import * as React from "react";
import { Badge, Button, Card, CopyButton, PageHeader, Select, cn } from "@kestiro/ui";
import { Check, Cloud, ExternalLink, GitBranch, Laptop } from "lucide-react";
import { pageItems, useProjects, useStatus } from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { placeLabel, useDefaultPlace } from "../../app/workspace/place";
import { isolationWords } from "../../lib/words";
import { useRunLocations } from "./api/hooks";
import type { RunLocation, RunsOn } from "./api/types";

const icon: Record<RunsOn, React.ReactNode> = { this_computer: <Laptop aria-hidden />, kestiro_cloud: <Cloud aria-hidden />, repository: <GitBranch aria-hidden /> };

/** Computers: where threads run, whether each place can take them, and where code goes for each. */
export default function ComputersPage() {
  usePageTitle("Computers");
  const status = useStatus();
  const projects = useProjects();
  const list = pageItems(projects.data);
  const [chosen, setChosen] = React.useState<string | null>(null);
  const pid = chosen ?? status.data?.project?.id ?? list[0]?.id;
  const locations = useRunLocations(pid);
  const [place, setPlace] = useDefaultPlace();
  const s = status.data;
  const ready = s?.engines.filter((e) => e.available).length ?? 0;

  const details = (l: RunLocation): [string, React.ReactNode][] => {
    if (l.id === "this_computer")
      return [
        ["Kestiro", s ? `Version ${s.version}` : "…"],
        ["Checks ready", s ? `${ready} of ${s.engines.length}` : "…"],
        ["Proof runs", s ? (s.sandbox.available ? (s.sandbox.kind ? isolationWords[s.sandbox.kind] : "Available") : (s.sandbox.reason ?? "Not available")) : "…"],
        ["AI model", s ? (s.model.connected ? (s.model.default ? s.model.default.slice(s.model.default.indexOf(":") + 1) : "Connected") : (s.model.reason ?? "Not connected")) : "…"],
        ["Connectors", "Connectors you set up on this computer; their keys stay here."],
      ];
    const hostedConnectors: [string, React.ReactNode] = ["Connectors", "Only connectors set up in Kestiro Cloud. Keys saved on this computer never leave it."];
    if (l.id === "kestiro_cloud") return [["Organization", l.organization ?? "Not linked"], hostedConnectors];
    return [
      hostedConnectors,
      ["Repository", l.repository ? l.repository.name || l.repository.url : "None set for this project"],
      ["Branch", l.repository?.branch ?? "The default branch"],
    ];
  };

  return (
    <>
      <PageHeader title="Computers" description="Where threads run. Each place says where your code goes before a thread starts, and a place that cannot take threads says why." />
      <div className="flex max-w-[960px] flex-col gap-4">
        {list.length > 1 ? (
          <div className="w-64">
            <Select aria-label="Project" size="sm" value={pid ?? null} onValueChange={(v) => v && setChosen(v)} options={list.map((p) => ({ value: p.id, label: p.name, description: p.path }))} />
          </div>
        ) : null}
        <QueryState query={locations} loadingLabel="Checking where threads can run" errorTitle="Could not check where threads can run" what="run locations">
          {(d) => (
            <ul className="grid gap-3 md:grid-cols-3" aria-label="Places">
              {d.items.map((l) => (
                <li key={l.id}>
                  <Card padding="md" className={cn("flex h-full flex-col gap-3", place === l.id && "border-border-3")} data-testid={`place-${l.id}`}>
                    <div className="flex items-center gap-2 [&_svg]:size-4 [&_svg]:text-text-2">
                      {icon[l.id]}
                      <h2 className="min-w-0 flex-1 truncate text-body font-semibold text-text">{l.id === "repository" ? placeLabel("repository", d.items) : l.label}</h2>
                      <Badge tone={l.available ? "success" : "outline"}>{l.available ? "Available" : l.url ? "In Kestiro Cloud" : "Not available"}</Badge>
                    </div>
                    {!l.available && l.reason ? <p className={cn("text-body-sm", l.url ? "text-text-2" : "text-medium")}>{l.reason}</p> : null}
                    <dl className="flex flex-col gap-1.5 text-body-sm">
                      <dt className="text-label text-text-3">Where code goes</dt>
                      <dd className="text-text-2">{l.code_goes}</dd>
                      <dt className="text-label text-text-3">What comes back</dt>
                      <dd className="text-text-2">{l.result}</dd>
                      {details(l).map(([k, v]) => (
                        <React.Fragment key={k}>
                          <dt className="text-label text-text-3">{k}</dt>
                          <dd className="text-text">{v}</dd>
                        </React.Fragment>
                      ))}
                    </dl>
                    {l.id === "kestiro_cloud" && !l.organization ? (
                      <div className="flex items-center gap-2 rounded-control border border-border-1 py-1 pr-1 pl-2">
                        <code className="flex-1 font-mono text-[12px] text-text">kestiro cloud link</code>
                        <CopyButton text="kestiro cloud link" label="Copy the link command" />
                      </div>
                    ) : null}
                    <div className="mt-auto">
                      {l.url ? (
                        <a href={l.url} target="_blank" rel="noreferrer noopener" className="inline-flex min-h-8 items-center gap-1.5 text-body-sm text-link underline-offset-2 hover:underline">
                          Open Threads in Kestiro Cloud <ExternalLink aria-hidden className="size-3.5" />
                        </a>
                      ) : place === l.id ? (
                        <span className="inline-flex items-center gap-1 text-label text-text-2">
                          <Check aria-hidden className="size-3.5" /> New threads run here
                        </span>
                      ) : (
                        <Button size="sm" variant="secondary" disabled={!l.available} title={l.available ? undefined : l.reason} onClick={() => setPlace(l.id)}>
                          Run new threads here
                        </Button>
                      )}
                    </div>
                  </Card>
                </li>
              ))}
            </ul>
          )}
        </QueryState>
      </div>
    </>
  );
}
