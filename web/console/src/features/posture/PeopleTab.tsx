import * as React from "react";
import { Badge, Button, DataTable, EmptyState, Input, Select, Sheet, type DataTableColumn } from "@kestiro/ui";
import { Search, UsersRound } from "lucide-react";
import { QueryState } from "../../components/States";
import { Facts } from "../findings/parts";
import { When } from "../protect/parts";
import { useIdentities, type IdentityFilter } from "./api";
import { IssueList, Named, TextLink, providerWords } from "./parts";
import type { PostureIdentity } from "./types";

const filterWords: Record<IdentityFilter, string> = {
  all: "Everyone and everything",
  with_findings: "With findings",
  admins: "Administrators",
  no_second_step: "No second sign-in step",
  unused: "Not used for 60 days",
  keys: "With long-lived keys",
  agents: "Used by AI agents",
};

const kindWords: Record<string, string> = { person: "Person", service: "Service account", app: "App", agent: "AI agent", role: "Role", group: "Group", guest: "Guest" };

const secondStep: Record<string, { label: string; tone: "critical" | "medium" | "success" | "neutral" }> = {
  none: { label: "None", tone: "critical" },
  weak: { label: "Can be phished", tone: "medium" },
  strong: { label: "Phishing-resistant", tone: "success" },
  some: { label: "On", tone: "neutral" },
};

function SecondStep({ i }: { i: PostureIdentity }) {
  const w = secondStep[i.mfa];
  if (w) return <Badge tone={w.tone}>{w.label}</Badge>;
  return <span className="text-text-2">{i.kind === "person" || i.kind === "guest" ? "Not known" : "Does not apply"}</span>;
}

/** Everyone and everything that can sign in to the connected accounts. */
export function PeopleTab() {
  const [show, setShow] = React.useState<IdentityFilter>("all");
  const [text, setText] = React.useState("");
  const [word, setWord] = React.useState("");
  const [open, setOpen] = React.useState<PostureIdentity | null>(null);
  React.useEffect(() => {
    const t = window.setTimeout(() => setWord(text.trim()), 300);
    return () => window.clearTimeout(t);
  }, [text]);
  const q = useIdentities(show, word);
  const rows = q.data?.pages.flatMap((p) => p.items) ?? [];
  const counts = q.data?.pages[0]?.counts ?? {};
  const columns: DataTableColumn<PostureIdentity>[] = [
    {
      id: "name",
      header: "Name",
      minWidth: 200,
      cell: (i) => (
        <span className="block min-w-0">
          <button type="button" className="block max-w-full cursor-pointer truncate rounded-control text-left font-medium text-text hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus" onClick={() => setOpen(i)}>
            {i.name}
          </button>
          {i.email && i.email !== i.name ? <span className="block truncate text-label font-normal text-text-2">{i.email}</span> : null}
        </span>
      ),
    },
    { id: "kind", header: "Kind", width: 130, hideBelow: "md", cell: (i) => (i.agent ? "AI agent" : (kindWords[i.kind] ?? i.kind)) },
    { id: "account", header: "Account", width: 170, hideBelow: "lg", cell: (i) => i.account_name },
    { id: "admin", header: "Rights", width: 150, hideBelow: "sm", cell: (i) => (!i.active ? <Badge tone="outline">Switched off</Badge> : i.admin ? <Badge tone={i.standing ? "high" : "medium"}>{i.standing ? "Always admin" : "Admin on request"}</Badge> : <Named name="Rights" until="sm:hidden"><span className="text-text-2">Ordinary</span></Named>) },
    { id: "mfa", header: "Second step", width: 160, hideBelow: "md", cell: (i) => <Named name="Second step" until="md:hidden"><SecondStep i={i} /></Named> },
    { id: "last", header: "Last used", width: 130, hideBelow: "lg", cell: (i) => <Named name="Last used" until="lg:hidden">{i.last_active ? <When iso={i.last_active} /> : <span className="text-text-2">{i.unused ? "Never" : "Not known"}</span>}</Named> },
    { id: "issues", header: "Findings", width: 100, align: "right", cell: (i) => <span className="tabular-nums">{i.issues.length}</span> },
  ];
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap gap-2">
        <div className="w-64 max-w-full">
          <Select
            aria-label="Show"
            size="sm"
            value={show}
            onValueChange={(v) => v && setShow(v)}
            options={(Object.keys(filterWords) as IdentityFilter[]).map((k) => ({ value: k, label: filterWords[k], meta: counts[k] }))}
          />
        </div>
        <div className="w-64 max-w-full">
          <Input size="sm" aria-label="Find by name, e-mail or account" placeholder="Find by name, e-mail or account" leading={<Search />} value={text} onChange={(e) => setText(e.target.value)} />
        </div>
      </div>
      <QueryState
        query={q}
        loadingLabel="Loading people and programs"
        errorTitle="Could not load people and programs"
        loadingVariant="table"
        what="people and programs"
        isEmpty={() => rows.length === 0}
        empty={
          show === "all" && !word ? (
            <EmptyState icon={<UsersRound />} title="Nobody here yet" description="Check a connected account to see who and what can sign in to it." command="kestiro accounts check" />
          ) : (
            <EmptyState
              icon={<UsersRound />}
              title="Nothing here for this filter"
              action={
                <Button
                  onClick={() => {
                    setShow("all");
                    setText("");
                  }}
                >
                  Show everyone and everything
                </Button>
              }
            />
          )
        }
      >
        {() => <DataTable aria-label="People and programs" rows={rows} columns={columns} getRowId={(i) => `${i.account_id} ${i.id}`} onRowOpen={setOpen} />}
      </QueryState>
      {q.hasNextPage ? (
        <div className="flex justify-center">
          <Button loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
            Load more
          </Button>
        </div>
      ) : null}
      <Sheet open={!!open} onOpenChange={(o) => !o && setOpen(null)} title={open?.name ?? ""} description={open ? `${open.agent ? "AI agent" : (kindWords[open.kind] ?? open.kind)} in ${open.account_name}` : undefined} width={520}>
        {open ? <Person i={open} /> : null}
      </Sheet>
    </div>
  );
}

function Person({ i }: { i: PostureIdentity }) {
  return (
    <div className="flex flex-col gap-5">
      <Facts
        items={[
          i.email ? ["E-mail", i.email] : null,
          ["Account", <TextLink key="a" to={`/accounts/${encodeURIComponent(i.account_id)}`}>{`${providerWords[i.provider].label} ${i.account_name}`}</TextLink>],
          ["State", i.active ? "Can sign in" : "Switched off"],
          ["Administrator", i.admin ? (i.standing ? "Yes, all the time" : "Yes, on request") : "No"],
          i.admin_via.length ? ["Through", i.admin_via.join(", ")] : null,
          ["Second sign-in step", <SecondStep key="m" i={i} />],
          ["Last used", i.last_active ? <When key="l" iso={i.last_active} /> : i.unused ? "Never" : "Not known"],
          i.keys ? ["Long-lived keys", i.oldest_key ? <span key="k">{i.keys}, the oldest made <When iso={i.oldest_key} /></span> : i.keys] : null,
          i.owner ? ["Owner", i.owner] : null,
        ]}
      />
      {i.issues.length ? <IssueList label={`Findings about ${i.name}`} issues={i.issues} /> : <p className="text-body-sm text-text-2">No findings about this identity.</p>}
    </div>
  );
}
