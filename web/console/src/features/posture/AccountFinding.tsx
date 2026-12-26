import * as React from "react";
import { Badge, Button, Skeleton } from "@kestiro/ui";
import { Globe } from "lucide-react";
import type { FindingDetail, ProofLabel } from "../../api";
import { useFindingAccount } from "./api";
import { TryDialog } from "./AccountPage";
import { ProviderIcon, TextLink, providerWords, providers } from "./parts";

/** Findings about connected accounts have rules like cloud.aws.storage-public. */
export function isAccountFinding(rule: string): boolean {
  const [family = "", provider = ""] = rule.split(".");
  return ["cloud", "identity", "signal", "supplier", "data"].includes(family) && (providers as string[]).includes(provider);
}

/** What the label of such a finding rests on: the settings of the account, not code. */
export const accountProof: Record<ProofLabel, string> = {
  verified: "Kestiro reached it from outside and signed the proof.",
  likely: "Kestiro read it in the settings of the account. It was not tried from outside.",
  lead: "Kestiro saw a sign of it in the account. A person has to look.",
};

export function accountReach(c: FindingDetail["context"]): string {
  return [c?.internet_exposed ? "Open to the internet" : "Not known to be open to the internet", c?.handles_money_or_personal_data ? "holds money or personal data" : ""].filter(Boolean).join(", ");
}

/** On the page of a finding about a connected account: where it is, what was seen, and the test from outside. */
export function AccountFinding({ uid, title }: { uid: string; title: string }) {
  const q = useFindingAccount(uid);
  const [trying, setTrying] = React.useState(false);
  if (q.isPending) return <Skeleton className="h-16" />;
  if (!q.data) return <p className="text-body-sm text-text-2">The account of this finding is no longer connected, so Kestiro cannot check it again.</p>;
  const { account: a, issue, can_try: canTry } = q.data;
  return (
    <div className="flex flex-col gap-3 text-body-sm">
      <div className="flex min-w-0 items-center gap-3">
        <ProviderIcon provider={a.provider} />
        <div className="min-w-0">
          <TextLink to={`/accounts/${encodeURIComponent(a.id)}`} className="font-medium">
            {a.name}
          </TextLink>
          <p className="break-all text-text-2">
            {providerWords[a.provider].label} {a.ref}
          </p>
        </div>
      </div>
      {issue ? (
        <>
          <p className="break-all text-text">{issue.name}</p>
          {issue.facts.length ? (
            <ul aria-label="What Kestiro saw" className="flex list-disc flex-col gap-1 pl-5 text-text">
              {issue.facts.map((f) => (
                <li key={f} className="break-words">
                  {f}
                </li>
              ))}
            </ul>
          ) : null}
        </>
      ) : (
        <p className="text-text">The last check of the account did not see this any more.</p>
      )}
      {a.code ? (
        <p className="text-text-2">
          <Badge tone="outline">In code</Badge> Fix proposes a change to the Terraform code in <span className="break-all font-mono text-[12px]">{a.code}</span>. No AI model is needed.
        </p>
      ) : (
        <p className="text-text-2">Follow the steps above. When Terraform manages this account, link its folder in the settings of the account and Kestiro proposes the change in the code.</p>
      )}
      {issue && canTry ? (
        <div>
          <Button size="sm" icon={<Globe />} onClick={() => setTrying(true)}>
            Try from outside…
          </Button>
        </div>
      ) : null}
      <TryDialog issue={trying && issue ? { ...issue, title: issue.title || title } : null} account={a} onClose={() => setTrying(false)} />
    </div>
  );
}
