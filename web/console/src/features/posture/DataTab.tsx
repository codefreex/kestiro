import { Badge, Banner, Card, EmptyState } from "@kestiro/ui";
import { Bot, Database, Globe, UserRound } from "lucide-react";
import { QueryState } from "../../components/States";
import { plural } from "../../lib/words";
import { When } from "../protect/parts";
import { useSensitiveData } from "./api";
import { Level, ProviderIcon, Section, TextLink, dataWord, providerWords, sentence } from "./parts";
import type { PostureData, SensitivePlace } from "./types";

/** Where personal data and secrets are, and who can reach them. */
export function DataTab() {
  const q = useSensitiveData();
  return (
    <QueryState
      query={q}
      loadingLabel="Loading sensitive data"
      errorTitle="Could not load sensitive data"
      what="sensitive data"
      isEmpty={(d) => d.places.length === 0 && d.not_searched.length === 0}
      empty={<EmptyState icon={<Database />} title="No sensitive data found" description="Kestiro looks for personal data and secrets in storage and databases that you connect. It looks at samples and keeps no copy." command="kestiro accounts connect database --samples" />}
    >
      {(d) => <Places d={d} />}
    </QueryState>
  );
}

function Places({ d }: { d: PostureData }) {
  const off = d.not_searched.filter((a) => !a.why);
  const partly = d.not_searched.filter((a) => a.why);
  return (
    <div className="flex flex-col gap-6">
      {partly.length ? (
        <Banner tone="warn" title={`${plural(partly.length, "account was", "accounts were")} not searched completely`}>
          <ul aria-label="Not searched completely" className="flex flex-col gap-1">
            {partly.map((a) => (
              <li key={a.account_id} className="break-words">
                <TextLink to={`/accounts/${encodeURIComponent(a.account_id)}`}>{a.name}</TextLink>: {a.why}
              </li>
            ))}
          </ul>
        </Banner>
      ) : null}
      {off.length ? (
        <Banner tone="info" title={`${plural(off.length, "account is", "accounts are")} not searched for personal data`}>
          <span>
            Turn on “Look for personal data” in the settings of{" "}
            {off.slice(0, 4).map((a, n) => (
              <span key={a.account_id}>
                {n ? ", " : ""}
                <TextLink to={`/accounts/${encodeURIComponent(a.account_id)}`}>{a.name}</TextLink>
              </span>
            ))}
            {off.length > 4 ? ` and ${off.length - 4} more` : ""}.
          </span>
        </Banner>
      ) : null}
      {d.places.length ? (
        <Section id="places" title={plural(d.places.length, "place with sensitive data", "places with sensitive data")} about="Kestiro looked at samples and kept no copy. Examples are masked.">
          <ul aria-label="Places with sensitive data" className="flex flex-col gap-3">
            {d.places.map((p) => (
              <li key={`${p.account_id} ${p.resource}`}>
                <Place p={p} />
              </li>
            ))}
          </ul>
        </Section>
      ) : (
        <EmptyState icon={<Database />} title="Nothing found in what could be searched" description="Some accounts were not searched, or not completely, so sensitive data may still be there." />
      )}
    </div>
  );
}

function Place({ p }: { p: SensitivePlace }) {
  const agents = p.readers.filter((r) => r.agent).length;
  return (
    <Card padding="md" className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start gap-3">
        <ProviderIcon provider={p.provider} />
        <div className="min-w-0 flex-1">
          <h3 className="break-all text-body font-semibold text-text">{p.name}</h3>
          <p className="text-body-sm text-text-2">
            {sentence(p.kind)} in <TextLink to={`/accounts/${encodeURIComponent(p.account_id)}`}>{`${providerWords[p.provider].label} ${p.account_name}`}</TextLink>
            {p.owner ? `, owner ${p.owner}` : ""}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          {p.public ? (
            <Badge tone="critical" icon={<Globe />}>
              Open to everyone
            </Badge>
          ) : null}
          {agents ? (
            <Badge tone="medium" icon={<Bot />}>
              {plural(agents, "AI agent can", "AI agents can")} reach it
            </Badge>
          ) : null}
        </div>
      </div>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="flex min-w-0 flex-col gap-2">
          <h4 className="text-label text-text-2">What is in it</h4>
          <ul className="flex flex-col gap-2 text-body-sm">
            {p.hits.map((h) => (
              <li key={`${h.kind} ${h.place}`} className="min-w-0">
                <span className="font-medium text-text">{dataWord(h.kind)}</span> <span className="break-all text-text-2">in {h.place}</span>
                <span className="block text-text-2">
                  {h.matches} of {h.sampled} samples{h.example ? <>, for example <span className="break-all font-mono text-[12px]">{h.example}</span></> : null}. Looked <When iso={h.checked_at} />.
                </span>
              </li>
            ))}
          </ul>
        </div>
        <div className="flex min-w-0 flex-col gap-2">
          <h4 className="text-label text-text-2">Who can reach it</h4>
          {p.readers.length ? (
            <ul className="flex flex-col gap-1.5 text-body-sm">
              {p.readers.map((r) => (
                <li key={`${r.id} ${r.level}`} className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                  <span aria-hidden className="text-text-2 [&_svg]:size-3.5">
                    {r.agent ? <Bot /> : <UserRound />}
                  </span>
                  <span className="min-w-0 break-all text-text">{r.name}</span>
                  {r.agent ? <Badge tone="medium">AI agent</Badge> : null}
                  <Level level={r.level} />
                  {r.via ? <span className="min-w-0 break-words text-text-2">{r.via}</span> : null}
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-body-sm text-text-2">{p.public ? "Everyone on the internet." : "Kestiro knows of nobody else."}</p>
          )}
        </div>
      </div>
    </Card>
  );
}

