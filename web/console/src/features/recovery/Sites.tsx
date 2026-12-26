import * as React from "react";
import { Link, useNavigate, useParams } from "react-router";
import { Badge, Banner, Button, Card, EmptyState, PageHeader, SeverityBadge, Stat } from "@kestiro/ui";
import { CheckCircle2, CreditCard, Globe, History, Plus, RefreshCw, ShoppingCart } from "lucide-react";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { count } from "../../lib/format";
import { plural } from "../../lib/words";
import { useCrumbs } from "../findings/parts";
import { When } from "../protect/parts";
import { useLookAtSite, useRecordSite, useRecoveryEvents, useSite, useSites } from "./api";
import { Notes, OutsideLink, TextLink, useAct } from "./checkParts";
import type { Site, SiteItem, SiteService } from "./types";

const connectors = "/extensions?view=connectors";

const icons: Record<SiteService, React.ReactNode> = { wordpress: <Globe />, woocommerce: <ShoppingCart />, shopify: <ShoppingCart />, stripe: <CreditCard /> };

function SiteIcon({ service }: { service: SiteService }) {
  return (
    <span aria-hidden className="flex size-8 shrink-0 items-center justify-center rounded-menu bg-hover text-text-2 [&_svg]:size-4">
      {icons[service]}
    </span>
  );
}

/** Connected websites, shops and payment accounts: what is in them and what is wrong. */
export function SitesTab() {
  const q = useSites();
  const navigate = useNavigate();
  const connect = (
    <Button variant="primary" icon={<Plus />} onClick={() => navigate(connectors)}>
      Connect a site
    </Button>
  );
  return (
    <section aria-labelledby="sites-title" className="flex min-w-0 flex-col gap-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h2 id="sites-title" className="text-heading text-text">
            Websites and shops
          </h2>
          <p className="max-w-[72ch] text-body-sm text-text-2">WordPress, WooCommerce, Shopify and Stripe. Kestiro reads what is installed and who has access, finds weak settings, and can undo changes that agents make.</p>
        </div>
        {q.data?.items.length ? connect : null}
      </div>
      <QueryState
        query={q}
        loadingLabel="Loading websites and shops"
        errorTitle="Could not load websites and shops"
        what="websites and shops"
        isEmpty={(d) => d.items.length === 0}
        empty={<EmptyState icon={<Globe />} title="No website or shop is connected" description="Connect a WordPress site, a WooCommerce or Shopify shop, or a Stripe account. Kestiro lists old plugins, unused administrators and keys with too many rights." action={connect} command="kestiro connect wordpress --url https://example.com" />}
      >
        {(d) => (
          <ul aria-label="Websites and shops" className="grid grid-cols-1 gap-3 lg:grid-cols-2">
            {d.items.map((s) => (
              <Card as="li" key={s.id} className="flex min-w-0 flex-col gap-2">
                <div className="flex min-w-0 items-center gap-3">
                  <SiteIcon service={s.service} />
                  <div className="min-w-0 flex-1">
                    <h3 className="text-subheading text-text">
                      <Link to={`/recovery/sites/${encodeURIComponent(s.id)}`} className="break-words text-text underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus">
                        {s.report?.name || s.name}
                      </Link>
                    </h3>
                    <p className="break-all text-label font-normal text-text-2">
                      {s.service_name}, {s.url}
                    </p>
                  </div>
                  {s.report?.issues.length ? <Badge tone="medium">{plural(s.report.issues.length, "finding")}</Badge> : null}
                </div>
                <p className="flex flex-wrap gap-x-2 text-label font-normal text-text-2">
                  {s.problem ? <span className="text-text">Could not be read: {s.problem}</span> : s.looked_at ? <span>Checked <When iso={s.looked_at} /></span> : <span>Not checked yet</span>}
                  <span>· {s.recorded ? "Changes can be undone" : "Changes are not recorded"}</span>
                </p>
              </Card>
            ))}
          </ul>
        )}
      </QueryState>
    </section>
  );
}

/** /recovery/sites/:id: one website, shop or payment account. */
export function SitePage() {
  const { id = "" } = useParams();
  useRecoveryEvents();
  const q = useSite(id);
  usePageTitle(q.data?.report?.name || q.data?.name || "Website or shop");
  return (
    <QueryState query={q} loadingLabel="Loading the site" errorTitle="Could not load the site" what="this site">
      {(s) => <Loaded s={s} />}
    </QueryState>
  );
}

const groups: { kind: string; title: string }[] = [
  { kind: "count", title: "What is in it" },
  { kind: "plugin", title: "Plugins" },
  { kind: "theme", title: "Themes" },
  { kind: "person", title: "People with access" },
  { kind: "right", title: "What the key may do" },
  { kind: "message", title: "Where it sends messages" },
  { kind: "payment", title: "Ways to pay" },
];

function Loaded({ s }: { s: Site }) {
  const name = s.report?.name || s.name;
  const crumbs = useCrumbs([{ label: "Recovery", to: "/recovery" }, { label: "Websites and shops", to: "/recovery?tab=sites" }, { label: name }]);
  const look = useLookAtSite();
  const record = useRecordSite();
  const act = useAct();
  const r = s.report;
  const left = (r?.items ?? []).filter((i) => !groups.some((g) => g.kind === i.kind));
  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        breadcrumbs={crumbs}
        title={name}
        description={
          <>
            {s.service_name}
            {r?.version ? ` ${r.version}` : ""} · {s.url ? <OutsideLink href={s.url}>{s.url}</OutsideLink> : null}
          </>
        }
        actions={
          s.connected ? (
            <>
              <Button variant="primary" icon={<RefreshCw />} loading={look.isPending} onClick={() => void act("Could not start the check", () => look.mutateAsync(s.id), { title: `Checking ${name}`, description: "It only reads. New findings show up here." })}>
                Check now
              </Button>
              {s.recorded ? null : (
                <Button icon={<History />} loading={record.isPending} onClick={() => void act("Could not record changes", () => record.mutateAsync(s.id), { title: "Changes are recorded from now on" })}>
                  Record changes
                </Button>
              )}
            </>
          ) : null
        }
      />
      {s.problem ? (
        <Banner tone="danger" title="The last check could not be done">
          {s.problem}
        </Banner>
      ) : null}
      {s.connected ? null : (
        <Banner tone="info" title="This one is only recorded">
          Its changes can be undone, but Kestiro has no connection to check it. <TextLink to={connectors}>Connect it</TextLink>
        </Banner>
      )}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Stat label="Findings" value={r ? count(r.issues.length) : "Not checked"} hint={r ? `${plural(r.checks, "question")} asked` : "Check it now to see what is wrong."} />
        <Stat label="Signed in as" value={<span className="break-all text-body font-semibold">{r?.account || "Not known"}</span>} hint={r ? <>Read <When iso={r.taken_at} /></> : undefined} />
        <Stat label="Undo" value={s.recorded ? "Ready" : "Off"} hint={s.recorded ? `Recorded as ${s.recorded}` : "Record changes to be able to undo them."} />
      </div>
      {r ? (
        r.issues.length ? (
          <section aria-labelledby="issues-title" className="flex flex-col gap-3">
            <h2 id="issues-title" className="text-heading text-text">
              What to fix
            </h2>
            <ul aria-label="What to fix" className="flex flex-col gap-3">
              {r.issues.map((x) => (
                <Card as="li" key={`${x.rule} ${x.on}`} className="flex min-w-0 flex-col gap-2">
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                    <SeverityBadge severity={x.severity} />
                    <h3 className="min-w-0 flex-1 basis-60 text-body font-semibold text-text">
                      {x.title}
                      {x.on ? <span className="block break-all text-body-sm font-normal text-text-2">{x.on}</span> : null}
                    </h3>
                  </div>
                  <p className="max-w-[72ch] break-words text-body-sm text-text">{x.why}</p>
                  <p className="max-w-[72ch] break-words text-body-sm text-text">
                    <span className="text-text-2">What to do: </span>
                    {x.fix}
                  </p>
                </Card>
              ))}
            </ul>
          </section>
        ) : (
          <EmptyState icon={<CheckCircle2 />} title="Nothing to fix" description={`Kestiro asked ${plural(r.checks, "question")} and found no weak setting.`} />
        )
      ) : null}
      {r?.items.length ? (
        <section aria-labelledby="inventory-title" className="flex flex-col gap-3">
          <h2 id="inventory-title" className="text-heading text-text">
            Inventory
          </h2>
          <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
            {[...groups, { kind: "", title: "Other" }].map((g) => {
              const items = g.kind ? r.items.filter((i) => i.kind === g.kind) : left;
              return items.length ? <Group key={g.title} title={g.title} items={items} /> : null;
            })}
          </div>
        </section>
      ) : null}
      <Notes title="Could not be read" items={r?.not_read} />
    </div>
  );
}

function Group({ title, items }: { title: string; items: SiteItem[] }) {
  return (
    <Card className="flex min-w-0 flex-col gap-2">
      <h3 className="text-label text-text-2">
        {title} ({items.length})
      </h3>
      <ul aria-label={title} className="flex max-h-72 flex-col gap-1.5 overflow-auto text-body-sm" tabIndex={0}>
        {items.map((i, n) => (
          <li key={`${i.name} ${n}`} className="flex min-w-0 flex-wrap items-baseline gap-x-2">
            <span className="min-w-0 break-words font-medium text-text">{i.name}</span>
            <span className="min-w-0 break-words text-text-2">{[i.version, i.state, i.detail].filter(Boolean).join(" · ")}</span>
          </li>
        ))}
      </ul>
    </Card>
  );
}
