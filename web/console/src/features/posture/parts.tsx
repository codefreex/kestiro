import * as React from "react";
import { Link } from "react-router";
import { Badge, SeverityBadge, cn, type BadgeTone } from "@kestiro/ui";
import { CheckCircle2, CircleAlert, CircleDashed, Cloud, Database, GitBranch, KeyRound, LoaderCircle, TriangleAlert, UsersRound, type LucideIcon } from "lucide-react";
import type { PostureAccount, PostureIssue, PostureProvider } from "./types";

export const providerWords: Record<PostureProvider, { label: string; about: string }> = {
  aws: { label: "AWS", about: "Storage, networks, servers, databases, clusters, keys and roles" },
  gcp: { label: "Google Cloud", about: "Storage, networks, servers, databases, clusters and service accounts" },
  azure: { label: "Azure", about: "Storage, networks, servers, databases, clusters and roles" },
  entra: { label: "Microsoft Entra", about: "People, administrators, second sign-in step, apps and sign-ins" },
  google_workspace: { label: "Google directory", about: "Mail and Docs accounts of your company: people, administrators, second sign-in step and connected apps" },
  okta: { label: "Okta", about: "People, administrators, second sign-in step, apps and tokens" },
  github: { label: "GitHub", about: "Members, owners, repositories, installed apps and tokens" },
  database: { label: "Database", about: "Tables with personal data, and who can read them" },
};

export const providers = Object.keys(providerWords) as PostureProvider[];

const providerIcons: Record<PostureProvider, LucideIcon> = {
  aws: Cloud,
  gcp: Cloud,
  azure: Cloud,
  entra: UsersRound,
  google_workspace: UsersRound,
  okta: KeyRound,
  github: GitBranch,
  database: Database,
};

export function ProviderIcon({ provider, className }: { provider: PostureProvider; className?: string }) {
  const Icon = providerIcons[provider] ?? Cloud;
  return (
    <span aria-hidden className={cn("flex size-8 shrink-0 items-center justify-center rounded-menu bg-hover text-text-2 [&_svg]:size-4", className)}>
      <Icon />
    </span>
  );
}

const statusWords: Record<string, { label: string; icon: React.ReactNode }> = {
  never: { label: "Not checked yet", icon: <CircleDashed aria-hidden className="size-3.5 text-text-2" /> },
  ok: { label: "Checked", icon: <CheckCircle2 aria-hidden className="size-3.5 text-success" /> },
  partial: { label: "Partly checked", icon: <TriangleAlert aria-hidden className="size-3.5 text-medium" /> },
  failed: { label: "Check failed", icon: <CircleAlert aria-hidden className="size-3.5 text-critical" /> },
};

/** How the last check of an account went, as an icon with words. */
export function AccountStatus({ account }: { account: Pick<PostureAccount, "status" | "checking"> }) {
  const w = account.checking
    ? { label: "Checking now", icon: <LoaderCircle aria-hidden className="size-3.5 animate-spin text-link motion-reduce:animate-none" /> }
    : (statusWords[account.status] ?? statusWords.never!);
  return (
    <span className="inline-flex items-center gap-1.5 text-body-sm text-text">
      {w.icon}
      {w.label}
    </span>
  );
}

export function Section({ id, title, about, action, children }: { id: string; title: string; about?: React.ReactNode; action?: React.ReactNode; children: React.ReactNode }) {
  return (
    <section aria-labelledby={id} className="flex min-w-0 flex-col gap-3">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h2 id={id} className="text-heading text-text">
            {title}
          </h2>
          {about ? <p className="max-w-[72ch] text-body-sm text-text-2">{about}</p> : null}
        </div>
        {action}
      </div>
      {children}
    </section>
  );
}

const linkClass = "rounded-control text-link underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus";

export function TextLink({ to, children, className }: { to: string; children: React.ReactNode; className?: string }) {
  return (
    <Link to={to} className={cn(linkClass, className)}>
      {children}
    </Link>
  );
}

/** A link to a finding by its id, shown with its number. */
export function FindingLink({ uid, id }: { uid?: string; id?: string }) {
  if (!id) return null;
  return <TextLink to={`/findings/${encodeURIComponent(uid || id)}`}>{id}</TextLink>;
}

export function Steps({ items, label }: { items: string[]; label: string }) {
  if (items.length === 0) return null;
  const Tag = items.length > 1 ? "ol" : "ul";
  return (
    <Tag aria-label={label} className={cn("flex flex-col gap-1 pl-5 text-body-sm text-text", items.length > 1 ? "list-decimal" : "list-disc")}>
      {items.map((s) => (
        <li key={s} className="break-words">
          {s}
        </li>
      ))}
    </Tag>
  );
}

/** One weakness: what it is, why it matters, what was seen and how to repair it. */
export function IssueItem({ issue, actions }: { issue: PostureIssue; actions?: React.ReactNode }) {
  return (
    <li className="border-b border-border-1 last:border-b-0">
      <details className="group">
        <summary className="flex cursor-pointer list-none flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3 hover:bg-hover focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-focus [&::-webkit-details-marker]:hidden">
          <SeverityBadge severity={issue.severity} />
          <span className="min-w-0 flex-1 basis-60 text-body-sm font-medium text-text">
            {issue.title}
            <span className="block break-all font-normal text-text-2">{issue.name}</span>
          </span>
          {issue.lead ? <Badge tone="lead">Needs a look</Badge> : null}
          {issue.finding ? <span className="font-mono text-[12px] text-text-2">{issue.finding}</span> : null}
        </summary>
        <div className="flex flex-col gap-3 px-4 pb-4 pt-1">
          <p className="max-w-[72ch] text-body-sm text-text">{issue.why}</p>
          {issue.facts.length ? (
            <div className="flex flex-col gap-1">
              <p className="text-label text-text-2">What Kestiro saw</p>
              <ul className="flex list-disc flex-col gap-1 pl-5 text-body-sm text-text">
                {issue.facts.map((f) => (
                  <li key={f} className="break-words">
                    {f}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
          {issue.fix.length ? (
            <div className="flex flex-col gap-1">
              <p className="text-label text-text-2">How to repair it</p>
              <Steps items={issue.fix} label={`How to repair: ${issue.title}`} />
            </div>
          ) : null}
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-body-sm">
            {issue.owner ? <span className="text-text-2">Owner: {issue.owner}</span> : null}
            {issue.finding ? (
              <TextLink to={`/findings/${encodeURIComponent(issue.finding_uid || issue.finding)}`}>
                Open {issue.finding}
              </TextLink>
            ) : null}
            {actions}
          </div>
        </div>
      </details>
    </li>
  );
}

export function IssueList({ issues, label, actions }: { issues: PostureIssue[]; label: string; actions?: (i: PostureIssue) => React.ReactNode }) {
  return (
    <ul aria-label={label} className="overflow-hidden rounded-panel border border-border-1 bg-card">
      {issues.map((i, n) => (
        <IssueItem key={i.finding_uid || `${i.rule} ${i.on} ${n}`} issue={i} actions={actions?.(i)} />
      ))}
    </ul>
  );
}

export const levelWords: Record<string, string> = {
  read: "Can read",
  write: "Can change",
  admin: "Full control",
  act_as: "Can act as",
  runs_as: "Runs as",
  network: "Can connect",
  member: "Member",
  holds: "Holds",
};

export function levelTone(level: string): BadgeTone {
  return level === "admin" ? "high" : level === "write" ? "medium" : "neutral";
}

export function Level({ level }: { level: string }) {
  return <Badge tone={levelTone(level)}>{levelWords[level] ?? level}</Badge>;
}

/** Kinds of sensitive data, in the words of the command line. */
const dataWords: Record<string, string> = {
  email: "E-mail addresses",
  phone: "Phone numbers",
  name: "Names of people",
  national_id: "National identity numbers",
  bank_account: "Bank accounts",
  card_number: "Card numbers",
  birth_date: "Dates of birth",
  address: "Home addresses",
  health: "Health data",
  salary: "Pay",
  password: "Passwords in clear text",
  secret: "Keys and tokens",
};

export function dataWord(kind: string): string {
  return dataWords[kind] ?? sentence(kind.replaceAll("_", " "));
}

/** On narrow screens a column without its heading needs its name. */
export function Named({ name, until, children }: { name: string; until: "sm:hidden" | "md:hidden" | "lg:hidden"; children: React.ReactNode }) {
  return (
    <>
      <span className={until}>{name}: </span>
      {children}
    </>
  );
}

export function sentence(s: string): string {
  return s ? s[0]!.toUpperCase() + s.slice(1) : s;
}

export function joinShort(items: string[], max = 3): string {
  return items.length <= max ? items.join(", ") : `${items.slice(0, max).join(", ")} and ${items.length - max} more`;
}
