import * as React from "react";
import { Badge, Banner } from "@kestiro/ui";
import { CircleAlert, CircleCheck, CircleMinus, ExternalLink } from "lucide-react";
import type { FixCandidate, FixUpgrade } from "../../api";
import { plural } from "../../lib/words";
import { Facts, Section } from "../findings/parts";
import { capital } from "./fixWords";

type State = "ok" | "bad" | "none";
const stateIcon: Record<State, React.ReactNode> = {
  ok: <CircleCheck aria-hidden className="size-4 text-success" />,
  bad: <CircleAlert aria-hidden className="size-4 text-critical" />,
  none: <CircleMinus aria-hidden className="size-4 text-text-2" />,
};

function CheckRow({ state, word, title, children }: { state: State; word: string; title: React.ReactNode; children?: React.ReactNode }) {
  return (
    <li className="flex gap-3 border-b border-border-1 py-2 last:border-b-0">
      <span className="mt-0.5 shrink-0">{stateIcon[state]}</span>
      <div className="min-w-0 flex-1 text-body-sm">
        <p className="break-words text-text">
          {title}
          <span className="text-text-2">{`: ${word}`}</span>
        </p>
        {children}
      </div>
    </li>
  );
}

/** Why a candidate can or cannot be used: how it was shown to work, what the reviewer said, and the project's own checks. */
export function CandidateReview({ c }: { c: FixCandidate }) {
  const rv = c.review;
  const stops = rv?.stops_working ?? [];
  return (
    <div className="flex flex-col gap-4">
      {c.discarded ? (
        <Banner tone="warn" title="This candidate cannot be used">
          <p className="break-words">{sentence(c.discarded)}</p>
        </Banner>
      ) : null}

      <Section title="How it was shown to work" id={`shown-${c.no}`}>
        <p className="text-body-sm text-text">{c.shown_text ? sentence(c.shown_text) : "Nothing shows it yet."}</p>
        {c.shown_by === "none" ? <p className="text-body-sm text-text-2">Kestiro never merges such a change by itself. Read it and try it before you do.</p> : null}
      </Section>

      <Section title="What changes for your users" id={`users-${c.no}`}>
        {stops.length > 0 ? (
          <>
            <p className="text-body-sm text-text">According to the review, this worked before and will not work any more. Check that nobody needs it.</p>
            <ul className="list-disc pl-5 text-body-sm text-text">
              {stops.map((s) => (
                <li key={s} className="break-words">{s}</li>
              ))}
            </ul>
          </>
        ) : (
          <p className="text-body-sm text-text-2">{rv ? "The review found nothing that worked before and stops working now." : "No model reviewed this change, so nothing is known about it."}</p>
        )}
      </Section>

      <Section title="Review by another model" id={`review-${c.no}`}>
        {rv ? (
          <>
            <Facts
              items={[
                ["Answer", rv.approved ? "Approved" : "Not approved"],
                ["Score", `${Math.round(rv.score * 100)} in 100`],
                rv.objection && !rv.approved ? ["What has to change", rv.objection] : null,
                rv.correctness ? ["Does it fix the flaw", rv.correctness] : null,
                rv.security ? ["Is it safe", rv.security] : null,
                rv.side_effects ? ["Side effects", rv.side_effects] : null,
                rv.notes ? ["Notes", rv.notes] : null,
                ["Reviewed by", <span className="font-mono text-[12px]">{rv.model}</span>],
              ]}
            />
          </>
        ) : (
          <p className="text-body-sm text-text-2">
            {c.unreviewed ? "No second model is connected, so nobody but you reviews this change." : "This candidate did not get to the review."}
          </p>
        )}
      </Section>

      {c.linters?.length || c.file_checks?.length ? (
        <Section title="Your project's own checks" id={`checks-${c.no}`}>
          <ul className="flex flex-col">
            {(c.linters ?? []).map((l) => (
              <CheckRow
                key={`${l.tool} ${l.command}`}
                state={l.state === "passed" ? "ok" : l.state === "failed" ? "bad" : "none"}
                word={l.state === "passed" ? (l.formatted ? "nothing new, and the change was put into your style" : "nothing new") : l.state === "failed" ? plural(l.new?.length ?? 0, "new problem") : "not installed here"}
                title={<code className="font-mono text-[12px]">{l.command || l.tool}</code>}
              >
                {l.new?.length ? (
                  <ul className="mt-1 flex flex-col gap-0.5 font-mono text-[12px] text-text-2">
                    {l.new.map((n, i) => (
                      <li key={i} className="break-words">{n}</li>
                    ))}
                  </ul>
                ) : null}
              </CheckRow>
            ))}
            {(c.file_checks ?? []).map((f) => (
              <CheckRow key={`${f.tool} ${f.target}`} state={f.state === "passed" ? "ok" : f.state === "failed" ? "bad" : "none"} word={f.state} title={<><code className="font-mono text-[12px]">{f.tool}</code> {f.target}</>}>
                {f.detail ? <p className="break-words text-label text-text-2">{f.detail}</p> : null}
              </CheckRow>
            ))}
          </ul>
        </Section>
      ) : null}

      {c.upgrade ? <UpgradeNotes u={c.upgrade} no={c.no} /> : null}
    </div>
  );
}

function UpgradeNotes({ u, no }: { u: FixUpgrade; no: number }) {
  const n = u.notes;
  return (
    <Section title={`${u.name} ${u.from} to ${u.to}`} id={`upgrade-${no}`} actions={u.breaking ? <Badge tone="medium">May break something</Badge> : undefined}>
      <Facts
        items={[
          ["Package manager", u.manager ?? u.ecosystem],
          u.direct ? null : ["Used by", "Another package that you use"],
          u.moved?.length ? ["Also changes", u.moved.map((m) => `${m.name} ${m.from ?? "new"} to ${m.to ?? "removed"}`).join(", ")] : null,
          u.also_fixes?.length ? ["Also closes", u.also_fixes.join(", ")] : null,
        ]}
      />
      {n?.breaking?.length ? (
        <div>
          <h3 className="text-label font-semibold text-text">Breaking changes in the release notes</h3>
          <ul className="mt-1 list-disc pl-5 text-body-sm text-text">
            {n.breaking.map((b, i) => (
              <li key={i} className="break-words">{b}</li>
            ))}
          </ul>
        </div>
      ) : null}
      {n?.releases?.length ? (
        <details>
          <summary className="cursor-pointer text-body-sm text-link">{`Read the release notes of ${plural(n.releases.length, "version")}`}</summary>
          <div className="mt-2 flex flex-col gap-3">
            {n.releases.map((r) => (
              <div key={r.version}>
                <h3 className="text-label font-semibold text-text">{r.version}</h3>
                {r.changes?.length ? (
                  <ul className="list-disc pl-5 text-body-sm text-text-2">
                    {r.changes.map((ch, i) => (
                      <li key={i} className="break-words">{ch}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-body-sm text-text-2">No notes for this version.</p>
                )}
              </div>
            ))}
          </div>
        </details>
      ) : null}
      {n?.note ? <p className="text-body-sm text-text-2">{n.note}</p> : null}
      {n?.url && /^https:\/\//.test(n.url) ? (
        <a href={n.url} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-body-sm text-link">
          {n.source ? `Release notes on ${n.source}` : "Release notes"}
          <ExternalLink aria-hidden className="size-3.5" />
          <span className="sr-only">(opens in a new tab)</span>
        </a>
      ) : null}
    </Section>
  );
}

function sentence(s: string): string {
  const t = capital(s.trim());
  return /[.!?…]$/.test(t) ? t : `${t}.`;
}
