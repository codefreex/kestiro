import { Link, Route, Routes, useNavigate, useSearchParams } from "react-router";
import { Badge, Button, DataTable, EmptyState, PageHeader, Tabs, useToast, type DataTableColumn } from "@kestiro/ui";
import { Cloud, Plus, RefreshCw } from "lucide-react";
import { describeError } from "../../api";
import { routeById } from "../../app/routeMeta";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { When } from "../protect/parts";
import { AccountPage } from "./AccountPage";
import { CompaniesTab } from "./CompaniesTab";
import { ChooseAccount, ConnectAccount } from "./ConnectPage";
import { DataTab } from "./DataTab";
import { PathsTab } from "./PathsTab";
import { PeopleTab } from "./PeopleTab";
import { useAccounts, useCheckAccount, usePostureEvents } from "./api";
import { AccountStatus, Named, ProviderIcon, providerWords } from "./parts";
import type { PostureAccount } from "./types";

/**
 * /accounts: the cloud accounts, sign-in directories, GitHub organizations and databases that
 * Kestiro reads. Tabs show the people and programs in them, other companies with access, where
 * personal data is and the ways an attacker could take. /accounts/connect sets one up and
 * /accounts/:id is one account.
 */
export default function AccountsPage() {
  usePostureEvents();
  return (
    <Routes>
      <Route index element={<Home />} />
      <Route path="connect" element={<ChooseAccount />} />
      <Route path="connect/:provider" element={<ConnectAccount />} />
      <Route path=":id" element={<AccountPage />} />
    </Routes>
  );
}

const tabs = ["accounts", "people", "companies", "data", "paths"] as const;
type TabId = (typeof tabs)[number];

function Home() {
  const meta = routeById("accounts");
  usePageTitle(meta.title);
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const asked = params.get("tab") as TabId;
  const tab: TabId = tabs.includes(asked) ? asked : "accounts";
  const q = useAccounts();
  const none = q.data?.items.length === 0;
  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={meta.title}
        description={meta.description}
        actions={
          none ? null : (
            <Button variant="primary" icon={<Plus />} onClick={() => navigate("/accounts/connect")}>
              Connect an account
            </Button>
          )
        }
      />
      {none ? (
        <NoAccounts />
      ) : (
        <Tabs<TabId>
          aria-label="Accounts"
          value={tab}
          onValueChange={(v) => setParams(v === "accounts" ? {} : { tab: v }, { replace: true })}
          panelClassName="pt-5"
          items={[
            { value: "accounts", label: "Accounts", content: <AccountsTab /> },
            { value: "people", label: "People and programs", content: <PeopleTab /> },
            { value: "companies", label: "Other companies", content: <CompaniesTab /> },
            { value: "data", label: "Sensitive data", content: <DataTab /> },
            { value: "paths", label: "Attack paths", content: <PathsTab /> },
          ]}
        />
      )}
    </div>
  );
}

function NoAccounts() {
  const navigate = useNavigate();
  return (
    <EmptyState
      icon={<Cloud />}
      title="No accounts connected"
      description="Connect a cloud account, a sign-in directory, a GitHub organization or a database. Kestiro only reads: it finds open storage, weak keys, unused administrators and other companies with too much access."
      action={
        <Button variant="primary" icon={<Plus />} onClick={() => navigate("/accounts/connect")}>
          Connect an account
        </Button>
      }
      command="kestiro accounts setup aws"
    />
  );
}

function AccountsTab() {
  const q = useAccounts();
  const navigate = useNavigate();
  const toast = useToast();
  const check = useCheckAccount();
  const run = async (a: PostureAccount) => {
    try {
      await check.mutateAsync(a.id);
      toast.show({ title: `Checking ${a.name}`, description: "New findings show up here when the check ends." });
    } catch (e) {
      const d = describeError(e);
      toast.show({ tone: "error", title: `Could not check ${a.name}`, description: d.detail ?? d.title });
    }
  };
  const columns: DataTableColumn<PostureAccount>[] = [
    {
      id: "name",
      header: "Account",
      minWidth: 200,
      sortValue: (a) => a.name,
      cell: (a) => (
        <span className="flex min-w-0 items-center gap-2.5">
          <ProviderIcon provider={a.provider} className="size-7" />
          <span className="min-w-0">
            <Link to={`/accounts/${encodeURIComponent(a.id)}`} className="block truncate font-medium text-text no-underline hover:underline">
              {a.name}
            </Link>
            <span className="block truncate text-label font-normal text-text-2">{providerWords[a.provider].label}</span>
          </span>
        </span>
      ),
    },
    { id: "status", header: "Status", width: 170, hideBelow: "sm", sortValue: (a) => a.status, cell: (a) => <AccountStatus account={a} /> },
    { id: "open", header: "Open findings", width: 130, align: "right", sortValue: (a) => a.open, cell: (a) => <span className="tabular-nums">{a.open}</span> },
    { id: "last", header: "Last check", width: 150, hideBelow: "md", sortValue: (a) => a.last_check_at ?? "", cell: (a) => <Named name="Last check" until="md:hidden">{a.last_check_at ? <When iso={a.last_check_at} /> : <span className="text-text-2">Never</span>}</Named> },
    { id: "owned", header: "Ownership", width: 140, hideBelow: "lg", cell: (a) => <Named name="Ownership" until="lg:hidden">{a.target ? a.owned ? <Badge tone="success">Proven</Badge> : <Badge tone="outline">Not proven</Badge> : <span className="text-text-2">Not needed</span>}</Named> },
    {
      id: "check",
      header: "Check",
      label: "Check now",
      width: 120,
      hideBelow: "sm",
      cell: (a) => (
        <Button
          size="sm"
          variant="ghost"
          icon={<RefreshCw />}
          disabled={a.checking}
          aria-label={`Check ${a.name} now`}
          onClick={(e) => {
            e.stopPropagation();
            void run(a);
          }}
        >
          Check
        </Button>
      ),
    },
  ];
  return (
    <QueryState query={q} loadingLabel="Loading accounts" errorTitle="Could not load the accounts" loadingVariant="table" what="the accounts">
      {(d) => <DataTable aria-label="Accounts" rows={d.items} columns={columns} getRowId={(a) => a.id} rowLabel={(a) => a.name} onRowOpen={(a) => navigate(`/accounts/${encodeURIComponent(a.id)}`)} />}
    </QueryState>
  );
}
