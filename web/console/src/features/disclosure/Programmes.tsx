import * as React from "react";
import { Link, useNavigate, useParams } from "react-router";
import { Badge, Banner, Button, Card, ConfirmDialog, EmptyState, Field, Input, PageHeader, Select, Textarea } from "@kestiro/ui";
import { CircleCheck, CircleX, Plus, ScrollText } from "lucide-react";
import { pageItems } from "../../api/hooks/paged";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { absoluteTime, relativeTime } from "../../lib/format";
import { plural } from "../../lib/words";
import { Facts, Pill, Section } from "../findings/parts";
import { BackLink } from "../protect/parts";
import { useAddProgramme, useProgramme, useProgrammeAction, useProgrammes, useRemoveProgramme, type AddProgrammeRequest, type DisclosureOverview, type DisclosureProgram, type DisclosureRule } from "./api";
import { AllowDialog, CheckForm, RulesDialog, TestForm } from "./ProgrammeForms";
import { FormDialog, Frame, OutLink, useRun } from "./parts";
import { answerWords, platformNames } from "./words";

const allowed = (p: DisclosureProgram, now = Date.now()) => !!p.authorization && !p.change && p.state === "active" && new Date(p.authorization.expires_at).getTime() > now;
/** Kestiro cannot read these itself: a person compares them with the programme's page. */
const byHand = (p: DisclosureProgram) => p.source === "manual" || p.source === "file";
const namesAddress = /(\*|[\w-]{2,})\.[\w*-]{2,}|\d+\.\d+/;
/** Nothing is tested on rules that are older than a day. */
const old = (p: DisclosureProgram, now = Date.now()) => !p.synced_at || now - new Date(p.synced_at).getTime() > 24 * 3_600_000;

function Permission({ programme: p }: { programme: DisclosureProgram }) {
  if (p.state !== "active") return <Pill status="stopped">Closed</Pill>;
  if (p.change) return <Pill status="waiting">Changed, look again</Pill>;
  if (allowed(p) && old(p)) return <Pill status="waiting">{byHand(p) ? "Compare it again" : "Read it again"}</Pill>;
  if (allowed(p)) return <Pill status="done">Testing allowed</Pill>;
  return <Pill status="idle">Testing not allowed</Pill>;
}

export function Programmes({ overview }: { overview: DisclosureOverview }) {
  const q = useProgrammes();
  const [adding, setAdding] = React.useState(false);
  const none = !!q.data && pageItems(q.data).length === 0;
  const add = (
    <Button variant="primary" icon={<Plus />} onClick={() => setAdding(true)}>
      Add a programme
    </Button>
  );
  return (
    <Frame section="programmes" overview={overview} actions={q.data && !none ? add : undefined}>
      <QueryState
        query={q}
        what="programmes"
        loadingLabel="Loading programmes"
        errorTitle="Could not load programmes"
        isEmpty={(d) => pageItems(d).length === 0}
        empty={
          <EmptyState
            icon={<ScrollText />}
            title="No programmes yet"
            description="Add a bug bounty programme or a security policy. Kestiro reads its scope and rules, and tests nothing outside them. Open-source projects you research are added by themselves."
            action={add}
          />
        }
      >
        {(d) => (
          <ul className="grid gap-3 md:grid-cols-2" aria-label="Programmes">
            {pageItems(d).map((p) => (
              <Card as="li" key={p.id} interactive padding="none" className="relative">
                <div className="flex h-full flex-col gap-2 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <Badge>{platformNames[p.platform]}</Badge>
                    <Permission programme={p} />
                  </div>
                  <Link
                    to={`/disclosure/programmes/${encodeURIComponent(p.id)}`}
                    className="text-body font-medium break-words text-text after:absolute after:inset-0 after:rounded-card hover:text-link focus-visible:outline-none focus-visible:after:outline-2 focus-visible:after:outline-focus"
                  >
                    {p.name}
                  </Link>
                  <p className="text-body-sm text-text-2">
                    {plural(p.scope.filter((s) => s.in_scope).length, "entry", "entries")} in scope
                    {p.synced_at ? ` · read ${relativeTime(p.synced_at)}` : ""}
                  </p>
                </div>
              </Card>
            ))}
          </ul>
        )}
      </QueryState>
      {q.hasNextPage ? (
        <Button variant="ghost" loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
          Show more
        </Button>
      ) : null}
      {adding ? <AddDialog overview={overview} close={() => setAdding(false)} /> : null}
    </Frame>
  );
}

type From = AddProgrammeRequest["from"];

const lines = (v: string) =>
  v
    .split("\n")
    .map((x) => x.trim())
    .filter(Boolean);

const ways: { value: From; label: string; description: string }[] = [
  { value: "platform", label: "From a platform", description: "HackerOne, Intigriti or YesWeHack" },
  { value: "file", label: "From a file", description: "A saved scope or brief, or rules you wrote down" },
  { value: "security_txt", label: "From a security.txt", description: "A company that says how to report" },
  { value: "manual", label: "Write it down", description: "Any other written policy" },
];
const firstPlatform: Record<From, string | undefined> = { platform: "hackerone", file: "bugcrowd", security_txt: undefined, manual: "vendor" };

function AddDialog({ overview, close }: { overview: DisclosureOverview; close: () => void }) {
  const add = useAddProgramme();
  const navigate = useNavigate();
  const [f, setF] = React.useState<AddProgrammeRequest>({ from: "platform", platform: "hackerone" });
  const set = (k: Exclude<keyof AddProgrammeRequest, "in_scope" | "out_of_scope">) => (e: { target: { value: string } }) => setF((x) => ({ ...x, [k]: e.target.value }));
  const line = overview.platforms.find((p) => p.id === f.platform);
  const platforms = f.from === "platform" ? overview.platforms.filter((p) => p.import === "api") : overview.platforms;
  const [scope, setScope] = React.useState({ in: "", out: "" });
  const ok = {
    platform: !!f.platform && !!f.handle?.trim(),
    file: !!f.platform && !!f.file?.trim(),
    security_txt: !!f.host?.trim(),
    manual: !!f.platform && !!f.name?.trim(),
  }[f.from];
  return (
    <FormDialog
      open
      onOpenChange={(o) => !o && close()}
      title="Add a programme"
      description="Adding a programme allows nothing yet. You read its rules and confirm them on the next page."
      confirmLabel="Add programme"
      confirmingLabel="Reading the scope…"
      disabled={!ok}
      onConfirm={async () => {
        const p = await add.mutateAsync(f.from === "manual" ? { ...f, in_scope: lines(scope.in), out_of_scope: lines(scope.out) } : f);
        navigate(`/disclosure/programmes/${encodeURIComponent(p.id)}`);
      }}
    >
      <Field label="Where from">
        <Select options={ways} value={f.from} onValueChange={(v) => v && setF({ from: v, platform: firstPlatform[v] })} />
      </Field>
      {f.from === "security_txt" ? (
        <Field label="Domain" description="Kestiro reads /.well-known/security.txt there and nothing else.">
          <Input value={f.host ?? ""} onChange={set("host")} placeholder="example.com" />
        </Field>
      ) : (
        <>
          <Field label="Platform" description={f.from === "manual" ? undefined : line?.import_note}>
            <Select
              options={platforms.map((p) => ({ value: p.id as string, label: p.name, description: f.from === "platform" && p.needs_key && !p.connected ? "Needs your key first, see Limits" : undefined }))}
              value={f.platform ?? null}
              onValueChange={(v) => v && setF((x) => ({ ...x, platform: v }))}
            />
          </Field>
          <Field label={f.from === "platform" ? "Name in the programme's address" : "Short name"} optional={f.from !== "platform"}>
            <Input mono value={f.handle ?? ""} onChange={set("handle")} placeholder="acme" />
          </Field>
        </>
      )}
      {f.from === "file" ? (
        <Field label="Content of the file" description="What the platform lets you save (JSON or CSV), or YAML with name, in_scope and out_of_scope.">
          <Textarea mono value={f.file ?? ""} onChange={set("file")} rows={6} autoGrow maxRows={14} />
        </Field>
      ) : null}
      {f.from === "manual" ? (
        <>
          <Field label="Name">
            <Input value={f.name ?? ""} onChange={set("name")} />
          </Field>
          <Field label="Address of the policy" optional>
            <Input type="url" value={f.url ?? ""} onChange={set("url")} placeholder="https://" />
          </Field>
          <Field label="Mail address for reports" optional>
            <Input type="email" value={f.email ?? ""} onChange={set("email")} />
          </Field>
          <Field label="In scope" description="One address or repository a line, as the policy names it." optional>
            <Textarea mono value={scope.in} onChange={(e) => setScope({ ...scope, in: e.target.value })} rows={3} autoGrow maxRows={10} placeholder={"https://shop.example.com\n*.api.example.com"} />
          </Field>
          <Field label="Not allowed" description="One a line. What is written here always wins." optional>
            <Textarea mono value={scope.out} onChange={(e) => setScope({ ...scope, out: e.target.value })} rows={2} autoGrow maxRows={10} />
          </Field>
        </>
      ) : null}
    </FormDialog>
  );
}

export function ProgrammePage() {
  const { id = "" } = useParams();
  const q = useProgramme(id);
  usePageTitle(q.data?.name ?? "Programme");
  return (
    <div className="flex w-full max-w-[860px] flex-col gap-5">
      <BackLink to="/disclosure/programmes">All programmes</BackLink>
      <QueryState query={q} what="this programme" loadingLabel="Loading the programme" errorTitle="Could not load this programme">
        {(p) => <ProgrammeView programme={p} />}
      </QueryState>
    </div>
  );
}

const harbourWords = { full: "Yes", partial: "In part", none: "No", unknown: "Not known" } as const;

export function ProgrammeView({ programme: p }: { programme: DisclosureProgram }) {
  const run = useRun();
  const act = useProgrammeAction();
  const remove = useRemoveProgramme();
  const navigate = useNavigate();
  const [open, setOpen] = React.useState<"rules" | "allow" | "remove" | "compare">();
  const close = () => setOpen(undefined);
  const doing = (a: string) => act.isPending && act.variables?.action === a;
  const a = p.authorization;
  const ok = allowed(p);
  const automation = p.rules.automation.answer;
  const harbour = p.rules.safe_harbour === "full" || p.rules.safe_harbour === "partial";
  return (
    <>
      <PageHeader
        title={p.name}
        description={
          <>
            {platformNames[p.platform]}
            {p.url ? (
              <>
                {" · "}
                <OutLink href={p.url}>{p.url.replace(/^https?:\/\//, "")}</OutLink>
              </>
            ) : null}
          </>
        }
        meta={<Permission programme={p} />}
        actions={
          <>
            {byHand(p) ? (
              <Button onClick={() => setOpen("compare")}>It has not changed</Button>
            ) : (
              <Button loading={doing("sync")} loadingLabel="Reading…" onClick={() => void run(() => act.mutateAsync({ id: p.id, action: "sync" }), "Read the programme again")}>
                Read again
              </Button>
            )}
            <Button variant="ghost" onClick={() => setOpen("remove")}>
              Remove
            </Button>
          </>
        }
      />
      {p.sync_error ? (
        <Banner tone="warn" title="Could not read the programme">
          {p.sync_error}
        </Banner>
      ) : null}
      {p.state === "active" ? null : (
        <Banner tone="warn" title="This programme is closed">
          {p.state_note ?? "Nothing is tested or drafted for it."}
        </Banner>
      )}
      {ok && old(p) ? (
        <Banner tone="warn" title={byHand(p) ? "Compare it with the programme's page" : "Read the programme again"}>
          {byHand(p) ? "Kestiro cannot read this programme itself. A day after you last compared it, tests stop until you say that it has not changed." : "Its scope was last read more than a day ago, so nothing is tested until it is read again."}
        </Banner>
      ) : null}
      {p.change ? (
        <Section
          id="change"
          title="The programme changed"
          description={`Noticed ${absoluteTime(p.change.at)}. Tests are off until you accept it and confirm the permission again.`}
          actions={
            <Button variant="primary" size="sm" loading={doing("accept-change")} onClick={() => void run(() => act.mutateAsync({ id: p.id, action: "accept-change" }), "Accepted the change")}>
              Accept the change
            </Button>
          }
        >
          <ul className="flex flex-col gap-1 text-body-sm text-text">
            {(p.change.added ?? []).map((s) => (
              <li key={`+${s.kind}${s.value}${s.in_scope}`} className="break-all">
                Added: {s.value}
                {s.in_scope ? "" : " (not allowed)"}
              </li>
            ))}
            {(p.change.removed ?? []).map((s) => (
              <li key={`-${s.kind}${s.value}${s.in_scope}`} className="break-all">
                Removed: {s.value}
              </li>
            ))}
            {(p.change.rules ?? []).map((s) => (
              <li key={s}>{s}</li>
            ))}
          </ul>
        </Section>
      ) : null}

      <Section
        id="permission"
        title="Permission to test"
        description={ok ? "Kestiro may test what is in scope, at the programme's speed." : "Nothing is sent to this programme's systems until you confirm its rules."}
        actions={
          ok ? (
            <Button size="sm" loading={doing("revoke")} onClick={() => void run(() => act.mutateAsync({ id: p.id, action: "revoke" }), "Took the permission back")}>
              Take it back
            </Button>
          ) : (
            <Button size="sm" variant="primary" disabled={!!p.change || automation !== "yes" || !harbour || p.state !== "active"} onClick={() => setOpen("allow")}>
              Allow testing
            </Button>
          )
        }
      >
        {ok && a ? (
          <Facts
            items={[
              ["Confirmed", `${absoluteTime(a.at)} by ${a.by}`],
              ["Ends", absoluteTime(a.expires_at)],
              ["Rule", <q key="q">{a.quote}</q>],
              ["Safe harbour", <q key="s">{a.safe_harbour}</q>],
            ]}
          />
        ) : automation === "no" ? (
          <p className="text-body-sm text-text-2">The programme forbids automated testing. Kestiro sends it nothing and drafts nothing for it.</p>
        ) : automation === "unknown" || !harbour ? (
          <p className="text-body-sm text-text-2">Write down the rules first: whether automated testing is allowed, and the sentence that protects researchers. Unknown counts as no.</p>
        ) : null}
        {ok ? <TestForm programme={p} /> : null}
      </Section>

      <Section
        id="rules"
        title="Rules"
        description="Each answer needs the programme's own sentence."
        actions={
          <Button size="sm" onClick={() => setOpen("rules")}>
            Edit rules
          </Button>
        }
      >
        <Facts
          items={[
            ["Automated testing", <Rule key="1" rule={p.rules.automation} />],
            ["Reports written with AI", <Rule key="2" rule={p.rules.ai_reports} />],
            ["Publishing", <Rule key="3" rule={p.rules.publish} />],
            ["Safe harbour", <Quoted key="4" word={harbourWords[p.rules.safe_harbour]} quote={p.rules.safe_harbour_quote} />],
            !!p.rules.rate_per_second && ["Speed", `At most ${plural(p.rules.rate_per_second, "request")} a second`],
            !!p.rules.user_agent && ["Name we use", <code key="ua" className="font-mono text-code break-all">{p.rules.user_agent}</code>],
            !!p.rules.not_accepted?.length && ["Not accepted", p.rules.not_accepted.join(", ")],
          ]}
        />
        {p.rules.policy ? (
          <details>
            <summary className="cursor-pointer text-body-sm text-link">The policy as written</summary>
            <p tabIndex={0} className="mt-2 max-h-80 overflow-auto rounded-control border border-border-1 p-3 text-body-sm break-words whitespace-pre-wrap text-text-2">
              {p.rules.policy}
            </p>
          </details>
        ) : null}
      </Section>

      <Section id="scope" title="Scope" description={p.synced_at ? (byHand(p) ? `Compared ${relativeTime(p.synced_at)}. To change it, add the programme again under the same name.` : `Read ${relativeTime(p.synced_at)}. Read again every day.`) : undefined}>
        <CheckForm id={p.id} />
        {p.scope.length === 0 ? <p className="text-body-sm text-text-2">The programme lists nothing. Kestiro tests nothing for it.</p> : null}
        <ul className="flex flex-col" aria-label="Scope entries">
          {p.scope.map((s) => (
            <li key={`${s.kind}${s.value}${s.in_scope}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-border-1 py-2 last:border-b-0">
              {s.in_scope ? <CircleCheck aria-hidden className="size-4 shrink-0 text-success" /> : <CircleX aria-hidden className="size-4 shrink-0 text-critical" />}
              <span className="min-w-0 flex-1 font-mono text-code break-all text-text">{s.value}</span>
              <span className="text-label font-normal text-text-2">
                {s.in_scope ? "In scope" : "Not allowed"}
                {s.max_severity ? ` · up to ${s.max_severity}` : ""}
              </span>
              {s.note ? <p className="w-full pl-7 text-body-sm text-text-2">{s.note}</p> : null}
              {!s.in_scope && !namesAddress.test(s.value) ? <p className="w-full pl-7 text-body-sm text-text-2">Kestiro finds no address in this. Mind it yourself when you choose what to test.</p> : null}
            </li>
          ))}
        </ul>
      </Section>

      {open === "rules" ? <RulesDialog programme={p} close={close} /> : null}
      {open === "allow" ? <AllowDialog programme={p} close={close} /> : null}
      <ConfirmDialog
        open={open === "compare"}
        onOpenChange={(o) => !o && close()}
        tone="primary"
        title="Has nothing changed?"
        description="Open the programme's page and compare its rules and its scope with what is written down here. Kestiro cannot read this programme itself."
        confirmLabel="Nothing has changed"
        confirmingLabel="Saving…"
        onConfirm={async () => {
          await run(() => act.mutateAsync({ id: p.id, action: "sync", body: { still_holds: true } }), "Noted that it still holds");
        }}
      />
      <ConfirmDialog
        open={open === "remove"}
        onOpenChange={(o) => !o && close()}
        title={`Remove ${p.name}?`}
        description="Its rules, scope and permission are deleted. A programme with reports cannot be removed."
        confirmLabel="Remove programme"
        confirmingLabel="Removing…"
        onConfirm={async () => {
          if (await run(() => remove.mutateAsync(p.id), "Removed the programme")) navigate("/disclosure/programmes");
        }}
      />
    </>
  );
}

const Rule = ({ rule }: { rule: DisclosureRule }) => <Quoted word={answerWords[rule.answer]} quote={rule.quote} />;

function Quoted({ word, quote }: { word: string; quote?: string }) {
  return (
    <span className="flex flex-col gap-0.5">
      <span>{word}</span>
      {quote ? <q className="text-text-2">{quote}</q> : null}
    </span>
  );
}
