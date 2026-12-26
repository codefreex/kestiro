import * as React from "react";
import { Link, Route, Routes, useNavigate, useParams } from "react-router";
import {
  Banner,
  Button,
  CodeBlock,
  ConfirmDialog,
  DataTable,
  Dialog,
  EmptyState,
  EnvironmentBadge,
  Field,
  Input,
  PageHeader,
  RadioGroup,
  Select,
  Tabs,
  useMediaQuery,
  useToast,
  type DataTableColumn,
} from "@kestiro/ui";
import { BadgeCheck, CircleAlert, Clock, Globe, MonitorSmartphone, Plus, SearchX, ShieldQuestion, Trash2 } from "lucide-react";
import {
  describeError,
  isApiError,
  pageItems,
  useAddAsset,
  useAsset,
  useAssets,
  useRemoveAsset,
  useVerifyAsset,
  type Asset,
  type AssetKind,
  type AssetStatus,
  type AssetVerifyResult,
  type Environment,
} from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { routeById } from "../../app/routeMeta";
import { environmentLabels } from "../../lib/automation";
import { absoluteTime, relativeTime } from "../../lib/format";
import { assetKindWords, assetStatusWords } from "../../lib/words";
import { Facts, Section, useCrumbs } from "../findings/parts";
import { CloudRoleProof } from "../posture/CloudRoleProof";

/** Route module for /assets/*: the list, and one asset at /assets/:id with how to verify it. */
export default function AssetsPage() {
  return (
    <Routes>
      <Route index element={<AssetsList />} />
      <Route path=":id" element={<AssetDetail />} />
    </Routes>
  );
}

const statusIcon: Record<AssetStatus, React.ReactNode> = {
  verified: <BadgeCheck aria-hidden className="size-3.5 text-success" />,
  unverified: <ShieldQuestion aria-hidden className="size-3.5 text-medium" />,
  expired: <Clock aria-hidden className="size-3.5 text-medium" />,
  other_machine: <MonitorSmartphone aria-hidden className="size-3.5 text-text-2" />,
};

export function AssetStatusText({ status }: { status: AssetStatus }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-body-sm text-text">
      {statusIcon[status]}
      {assetStatusWords[status]}
    </span>
  );
}

/** Kinds people prove with a DNS record or a file on the web server. */
const webKinds: AssetKind[] = ["domain", "host", "url"];
const addKinds: AssetKind[] = ["domain", "host", "url", "cloud_account"];
const ALL = "all";

function AssetsList() {
  const route = routeById("assets");
  usePageTitle(route.title);
  const navigate = useNavigate();
  const narrow = useMediaQuery("(max-width: 720px)");
  const [status, setStatus] = React.useState<AssetStatus | typeof ALL>(ALL);
  const [env, setEnv] = React.useState<Environment | typeof ALL>(ALL);
  const [addOpen, setAddOpen] = React.useState(false);
  const q = useAssets({ ...(status === ALL ? {} : { status }), ...(env === ALL ? {} : { env }) });
  const rows = pageItems(q.data);
  const filtered = status !== ALL || env !== ALL;

  const columns: DataTableColumn<Asset>[] = [
    {
      id: "value",
      header: "Asset",
      cell: (a) => (
        <Link to={`/assets/${encodeURIComponent(a.id)}`} className="font-mono text-[12px] text-text no-underline hover:underline" title={a.value}>
          {a.value}
        </Link>
      ),
    },
    { id: "status", header: "Status", width: 200, cell: (a) => <AssetStatusText status={a.status} /> },
    ...(narrow
      ? []
      : ([
          { id: "kind", header: "Kind", width: 130, cell: (a: Asset) => assetKindWords[a.kind] },
          { id: "env", header: "Environment", width: 140, cell: (a: Asset) => <EnvironmentBadge environment={environmentLabels[a.env]} /> },
          {
            id: "expires",
            header: "Proof valid until",
            width: 160,
            cell: (a: Asset) => (a.expires_at ? <time dateTime={a.expires_at} title={absoluteTime(a.expires_at)}>{relativeTime(a.expires_at)}</time> : <span className="text-text-2">No proof yet</span>),
          },
        ] satisfies DataTableColumn<Asset>[])),
  ];

  return (
    <>
      <PageHeader
        title={route.title}
        description={route.description}
        actions={
          <Button variant="primary" icon={<Plus />} onClick={() => setAddOpen(true)}>
            Add an asset
          </Button>
        }
      >
        <div className="flex flex-wrap gap-2">
          <div className="w-48">
            <Select
              aria-label="Show assets with status"
              size="sm"
              value={status}
              onValueChange={(v) => v && setStatus(v as AssetStatus | typeof ALL)}
              options={[{ value: ALL, label: "Any status" }, ...(Object.keys(assetStatusWords) as AssetStatus[]).map((s) => ({ value: s, label: assetStatusWords[s] }))]}
            />
          </div>
          <div className="w-44">
            <Select
              aria-label="Show assets in environment"
              size="sm"
              value={env}
              onValueChange={(v) => v && setEnv(v as Environment | typeof ALL)}
              options={[{ value: ALL, label: "Every environment" }, ...(["production", "staging", "lab"] as Environment[]).map((e) => ({ value: e, label: environmentLabels[e] }))]}
            />
          </div>
        </div>
      </PageHeader>
      <QueryState
        query={q}
        loadingLabel="Loading assets"
        errorTitle="Could not load assets"
        loadingVariant="table"
        what="assets"
        isEmpty={(d) => pageItems(d).length === 0}
        empty={
          filtered ? (
            <EmptyState
              icon={<Globe />}
              title="No assets match"
              action={
                <Button
                  onClick={() => {
                    setStatus(ALL);
                    setEnv(ALL);
                  }}
                >
                  Show every asset
                </Button>
              }
            />
          ) : (
            <EmptyState
              icon={<Globe />}
              title="No assets yet"
              description="Add the domains and hosts you own, then prove it with a DNS record or a file. Kestiro never tests anything that is not here and verified."
              action={
                <Button variant="primary" onClick={() => setAddOpen(true)}>
                  Add an asset
                </Button>
              }
              command="kestiro assets add example.com"
            />
          )
        }
      >
        {() => <DataTable aria-label="Assets" rows={rows} columns={columns} getRowId={(a) => a.id} onRowOpen={(a) => navigate(`/assets/${encodeURIComponent(a.id)}`)} />}
      </QueryState>
      {q.hasNextPage ? (
        <div className="mt-3 flex justify-center">
          <Button loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
            Load more
          </Button>
        </div>
      ) : null}
      <AddAssetDialog open={addOpen} onOpenChange={setAddOpen} />
    </>
  );
}

const valueHints: Partial<Record<AssetKind, { label: string; placeholder: string }>> = {
  domain: { label: "Domain", placeholder: "example.com" },
  host: { label: "Host name or IP address", placeholder: "api.example.com" },
  url: { label: "Web address", placeholder: "https://app.example.com" },
  cloud_account: { label: "Cloud account", placeholder: "aws:123456789012" },
};

function AddAssetDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const add = useAddAsset();
  const navigate = useNavigate();
  const toast = useToast();
  const [kind, setKind] = React.useState<AssetKind>("domain");
  const [value, setValue] = React.useState("");
  const [env, setEnv] = React.useState<Environment>("production");
  const [tried, setTried] = React.useState(false);
  React.useEffect(() => {
    if (open) {
      setKind("domain");
      setValue("");
      setEnv("production");
      setTried(false);
      add.reset();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);
  const valueError = value.trim() === "" ? "Enter what you want to add." : undefined;
  const serverErr = add.isError ? describeError(add.error) : null;
  const fieldErr = add.isError && isApiError(add.error) ? add.error.problem.errors?.find((e) => e.field === "value")?.message : undefined;

  const submit = async () => {
    setTried(true);
    if (valueError) return;
    try {
      const a = await add.mutateAsync({ kind, value: value.trim(), env });
      onOpenChange(false);
      toast.show({ tone: "success", title: `Added ${a.value}`, description: "Prove you own it to let Kestiro test it." });
      navigate(`/assets/${encodeURIComponent(a.id)}`);
    } catch {
      // Shown in the dialog.
    }
  };

  const hint = valueHints[kind] ?? { label: "Value", placeholder: "" };
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Add an asset"
      description="After adding it, you prove you own it. Until then Kestiro will not test it."
      disablePointerDismissal
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button variant="primary" loading={add.isPending} loadingLabel="Adding…" onClick={submit}>
            Add the asset
          </Button>
        </>
      }
    >
      <form
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <Field label="Kind">
          <Select value={kind} onValueChange={(v) => v && setKind(v as AssetKind)} options={addKinds.map((k) => ({ value: k, label: assetKindWords[k] }))} />
        </Field>
        <Field label={hint.label} error={(tried ? valueError : undefined) ?? fieldErr}>
          <Input mono value={value} placeholder={hint.placeholder} onChange={(e) => setValue(e.target.value)} autoComplete="off" spellCheck={false} />
        </Field>
        <RadioGroup
          label="Environment"
          orientation="horizontal"
          value={env}
          onValueChange={(v) => setEnv(v as Environment)}
          options={(["production", "staging", "lab"] as Environment[]).map((e) => ({ value: e, label: environmentLabels[e] }))}
        />
        {serverErr && !fieldErr ? (
          <Banner tone="danger" title="Could not add the asset">
            {serverErr.detail ?? serverErr.title}
          </Banner>
        ) : null}
      </form>
    </Dialog>
  );
}

function AssetDetail() {
  const { id = "" } = useParams();
  const q = useAsset(id);
  const crumbs = useCrumbs([{ label: "Assets", to: "/assets" }, { label: q.data?.value ?? "Asset" }]);
  usePageTitle(q.data?.value ?? "Asset");
  if (q.isError && isApiError(q.error) && q.error.kind === "not_found") {
    return (
      <>
        <PageHeader title="Asset not found" breadcrumbs={crumbs} />
        <EmptyState icon={<SearchX />} title="There is no asset with this id" description="It may have been removed. Kestiro stops testing an asset as soon as it is removed." action={<Link to="/assets" className="text-body-sm font-medium text-link">Go to Assets</Link>} command="kestiro assets list" />
      </>
    );
  }
  return (
    <QueryState query={q} loadingLabel="Loading the asset" errorTitle="Could not load this asset" what="this asset">
      {(a) => <AssetView a={a} crumbs={crumbs} />}
    </QueryState>
  );
}

function AssetView({ a, crumbs }: { a: Asset; crumbs: ReturnType<typeof useCrumbs> }) {
  const navigate = useNavigate();
  const toast = useToast();
  const verify = useVerifyAsset();
  const remove = useRemoveAsset();
  const [result, setResult] = React.useState<AssetVerifyResult | null>(null);
  const [method, setMethod] = React.useState<"dns" | "file">("dns");
  const [confirmOpen, setConfirmOpen] = React.useState(false);
  const web = webKinds.includes(a.kind);

  const onVerify = async (m: "auto" | "dns" | "file" | "cloud") => {
    try {
      const r = await verify.mutateAsync({ id: a.id, method: m });
      setResult(r);
      if (r.verified) toast.show({ tone: "success", title: `Verified ${a.value}`, description: r.asset.expires_at ? `The proof is valid until ${absoluteTime(r.asset.expires_at)}.` : undefined });
      else toast.show({ tone: "error", title: `Could not verify ${a.value} yet`, description: "See what Kestiro found below." });
    } catch (e) {
      const d = describeError(e);
      toast.show({ tone: "error", title: "Could not run the check", description: d.detail ?? d.title });
    }
  };

  return (
    <>
      <PageHeader
        breadcrumbs={crumbs}
        title={<span className="font-mono break-all">{a.value}</span>}
        meta={
          <>
            <AssetStatusText status={a.status} />
            <EnvironmentBadge environment={environmentLabels[a.env]} />
          </>
        }
        actions={
          <>
            <Button variant={a.status === "verified" ? "secondary" : "primary"} icon={<BadgeCheck />} loading={verify.isPending} loadingLabel="Checking…" onClick={() => onVerify(web ? method : a.kind === "cloud_account" ? "cloud" : "auto")}>
              {a.status === "verified" ? "Check again" : "Verify"}
            </Button>
            <Button variant="danger" icon={<Trash2 />} onClick={() => setConfirmOpen(true)}>
              Remove
            </Button>
          </>
        }
      />
      {a.status === "expired" ? (
        <Banner tone="warn" title="The proof expired" className="mb-4">
          Kestiro stopped testing this asset. Keep the {a.kind === "cloud_account" ? "mark" : "record or file"} in place and check again.
        </Banner>
      ) : null}
      {a.status === "other_machine" ? (
        <Banner tone="info" title="Verified on another machine" className="mb-4">
          Each machine checks the proof itself before it tests. Run the check here too.
        </Banner>
      ) : null}
      {result ? <VerifyResultView r={result} /> : null}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1fr)_360px]">
        <Section
          title={a.status === "verified" ? "How it is proven" : "Prove you own it"}
          id="asset-proof"
          description={web ? "Use one of the two ways. Kestiro looks for the exact value below." : undefined}
        >
          {web ? (
            <Tabs listClassName="overflow-x-auto overflow-y-hidden"
              aria-label="Ways to prove ownership"
              value={method}
              onValueChange={(v) => setMethod(v as "dns" | "file")}
              items={[
                { value: "dns", label: "DNS record", content: <DnsInstructions a={a} /> },
                { value: "file", label: "File on your site", content: <FileInstructions a={a} /> },
              ]}
            />
          ) : a.kind === "cloud_account" ? (
            <CloudRoleProof target={a.value} />
          ) : (
            <div className="flex flex-col gap-3">
              <p className="text-body-sm text-text">This kind of asset is proven from the terminal on a machine that can reach it.</p>
              <CodeBlock compact language="shell" code={`kestiro assets verify ${a.value}`} label="Or from the terminal" />
            </div>
          )}
        </Section>
        <Section title="Details" id="asset-details">
          <Facts
            items={[
              ["Kind", assetKindWords[a.kind]],
              ["Environment", environmentLabels[a.env]],
              ["Added", absoluteTime(a.created_at)],
              a.verified_at ? ["Verified", absoluteTime(a.verified_at)] : null,
              a.expires_at ? ["Proof valid until", absoluteTime(a.expires_at)] : null,
              a.last_checked_at ? ["Last checked", relativeTime(a.last_checked_at)] : null,
              a.last_error ? ["Last problem", a.last_error] : null,
            ]}
          />
        </Section>
      </div>

      <ConfirmDialog
        open={confirmOpen}
        onOpenChange={setConfirmOpen}
        title={`Remove ${a.value}?`}
        description="Kestiro stops testing it at once. Findings already found stay in the list."
        undoNote="To test it again later, add it and prove ownership again."
        confirmLabel="Remove the asset"
        confirmingLabel="Removing…"
        onConfirm={async () => {
          try {
            await remove.mutateAsync(a.id);
            toast.show({ title: `Removed ${a.value}` });
            navigate("/assets");
          } catch (e) {
            const d = describeError(e);
            toast.show({ tone: "error", title: "Could not remove the asset", description: d.detail ?? d.title });
          }
        }}
      />
    </>
  );
}

function DnsInstructions({ a }: { a: Asset }) {
  if (!a.proof_record) return <p className="text-body-sm text-text-2">Kestiro has not made a proof value for this asset yet. Run the check once to create it.</p>;
  const names = a.dns_names ?? [];
  return (
    <ol className="flex list-decimal flex-col gap-3 pl-5 text-body-sm text-text">
      <li>
        At your DNS provider, add a TXT record
        {names.length > 0 ? (
          <>
            {" "}on <code className="font-mono text-[12px]">{names[0]}</code>
            {names.length > 1 ? (
              <>
                {" "}(or on <code className="font-mono text-[12px]">{names.slice(1).join(", ")}</code> if that name cannot hold a TXT record)
              </>
            ) : null}
          </>
        ) : null}
        {" "}with this value:
        <CodeBlock compact className="mt-2" code={a.proof_record} label="TXT record value" />
      </li>
      <li>Wait for the record to appear. That usually takes a few minutes, sometimes up to an hour.</li>
      <li>Choose Verify. The proof is valid for 30 days and is checked again before each test.</li>
    </ol>
  );
}

function FileInstructions({ a }: { a: Asset }) {
  if (!a.proof_record) return <p className="text-body-sm text-text-2">Kestiro has not made a proof value for this asset yet. Run the check once to create it.</p>;
  const url = a.verify_file_url;
  return (
    <ol className="flex list-decimal flex-col gap-3 pl-5 text-body-sm text-text">
      <li>
        Create a text file at <code className="font-mono text-[12px]">{a.verify_file_path ?? "/.well-known/kestiro-verify.txt"}</code> on your web server with this line:
        <CodeBlock compact className="mt-2" code={a.proof_record} label="File content" />
      </li>
      <li>
        Check that it opens over HTTPS
        {url ? (
          <>
            {" "}at <code className="font-mono text-[12px] break-all">{url}</code>
          </>
        ) : null}
        .
      </li>
      <li>Choose Verify. The proof is valid for 30 days and is checked again before each test.</li>
    </ol>
  );
}

function VerifyResultView({ r }: { r: AssetVerifyResult }) {
  if (r.verified) {
    return (
      <Banner tone="success" icon={<BadgeCheck />} title="Ownership verified" className="mb-4">
        {r.asset.expires_at ? `Kestiro can test it until ${absoluteTime(r.asset.expires_at)}.` : "Kestiro can test it now."}
      </Banner>
    );
  }
  return (
    <Banner tone="warn" icon={<CircleAlert />} title={r.revoked ? "The proof is gone, so verification was withdrawn" : "Not verified yet"} className="mb-4">
      {r.problems && r.problems.length > 0 ? (
        <ul className="list-disc pl-4">
          {r.problems.map((p) => (
            <li key={p}>{p}</li>
          ))}
        </ul>
      ) : (
        "Kestiro did not find the proof value."
      )}
      {r.tried.length > 0 ? <p className="mt-1">{`Checked: ${r.tried.join(", ")}.`}</p> : null}
    </Banner>
  );
}
