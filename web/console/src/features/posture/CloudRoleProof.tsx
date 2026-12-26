import { Banner, CodeBlock } from "@kestiro/ui";
import { QueryState } from "../../components/States";
import { useAccounts, useSetup } from "./api";
import { TextLink, providers } from "./parts";
import type { PostureProvider } from "./types";

/** How to prove that a cloud account is yours: the read-only access plus a mark that only an administrator can set. */
export function CloudRoleProof({ target }: { target: string }) {
  const cut = target.indexOf(":");
  const provider = target.slice(0, cut) as PostureProvider;
  const ref = target.slice(cut + 1);
  const known = providers.includes(provider);
  const setup = useSetup(known ? provider : "aws", { ref });
  const accounts = useAccounts();
  if (!known) return <p className="text-body-sm text-text">Write the account as aws:NUMBER, gcp:PROJECT or azure:SUBSCRIPTION. Kestiro does not know this one.</p>;
  const connected = accounts.data?.items.find((a) => a.target === target);
  return (
    <div className="flex flex-col gap-3 text-body-sm">
      <p className="text-text">Kestiro reads the account with the read-only access you gave it, and looks for a mark that only an administrator of the account can set.</p>
      {accounts.data && !connected ? (
        <Banner tone="info" title="Connect the account first">
          <TextLink to={`/accounts/connect/${provider}`}>Give Kestiro read-only access</TextLink>, then come back here.
        </Banner>
      ) : null}
      <QueryState query={setup} loadingLabel="Loading the steps" errorTitle="Could not load the steps" what="the steps">
        {(s) => <p className="break-words text-text">{s.prove || "Kestiro has no steps for this account yet. Run the check again after you connected it."}</p>}
      </QueryState>
      <CodeBlock compact language="shell" code={`kestiro assets verify ${target} --method cloud`} label="Or from the terminal" />
    </div>
  );
}
