import * as React from "react";
import { Link, useNavigate, useParams } from "react-router";
import { GuardrailFunnel } from "../codemap";
import { Badge, Banner, Button, Card, ConfirmDialog, DataTable, EmptyState, Field, PageHeader, Textarea, useToast, type DataTableColumn } from "@kestiro/ui";
import { AlertTriangle, CircleCheck, FileCode, FileSignature, ShieldCheck, ShieldOff, XCircle } from "lucide-react";
import { describeError, isApiError, useLintPolicy, usePolicies, usePolicy, useSavePolicy, useSignPolicy, type Policy, type PolicyLintResult, type PolicySummary } from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { absoluteTime } from "../../lib/format";
import { plural } from "../../lib/words";
import { BackLink, ReasonDialog, When } from "../protect/parts";
import { modeWords } from "../protect/words";

function policyName(p: PolicySummary): string {
  if (p.scope === "global") return "Global policy";
  return p.scope === "team" ? `Team ${p.target ?? ""}` : `Agent ${p.target ?? ""}`;
}

export function SignedBadge({ policy: p }: { policy: PolicySummary }) {
  return p.signed ? (
    <Badge tone="verified" icon={<FileSignature aria-hidden />}>
      Signed{p.signed_by ? ` by ${p.signed_by}` : ""}
    </Badge>
  ) : (
    <Badge tone="medium" icon={<AlertTriangle aria-hidden />}>
      Not signed
    </Badge>
  );
}

/* ------------------------------------------------------------ list */

// The fixed columns add up to 700 px; the table is never narrower than that plus room for the
// policy's name (on a phone it scrolls sideways inside its box instead of squashing the name).
const POLICY_TABLE_MIN_WIDTH = "min-w-[960px]";

const columns: DataTableColumn<PolicySummary>[] = [
  {
    id: "name",
    header: "Policy",
    sortValue: (p) => policyName(p),
    cell: (p) => (
      <Link to={`/agents/policies/${encodeURIComponent(p.id)}`} className="font-medium text-text underline-offset-2 hover:underline">
        {policyName(p)}
      </Link>
    ),
  },
  { id: "version", header: "Version", width: 90, align: "right", sortValue: (p) => p.version, cell: (p) => p.version },
  {
    id: "mode",
    header: "Runs as",
    width: 200,
    cell: (p) => (
      <span className="inline-flex items-center gap-1.5">
        {p.effective_mode === "enforce" ? <ShieldCheck aria-hidden className="size-3.5 text-verified" /> : <ShieldOff aria-hidden className="size-3.5 text-text-2" />}
        {modeWords[p.effective_mode].label}
        {p.mode !== p.effective_mode ? <span className="text-text-2">(asks for {modeWords[p.mode].label.toLowerCase()})</span> : null}
      </span>
    ),
  },
  { id: "signed", header: "Signature", width: 190, sortValue: (p) => (p.signed ? 1 : 0), cell: (p) => <SignedBadge policy={p} /> },
  { id: "rules", header: "Rules", width: 80, align: "right", cell: (p) => (p.rules === undefined ? "—" : p.rules) },
  { id: "updated", header: "Updated", width: 140, sortValue: (p) => p.updated_at, cell: (p) => <When iso={p.updated_at} /> },
];

export function PolicyList() {
  const navigate = useNavigate();
  const q = usePolicies();
  return (
    <div className="flex flex-col gap-4">
    <GuardrailFunnel />
    <QueryState
      query={{ ...q, data: q.data?.items }}
      loadingLabel="Loading policies"
      errorTitle="Could not load policies"
      loadingVariant="table"
      what="policies"
      isEmpty={(xs) => xs.length === 0}
      empty={
        <EmptyState
          icon={<FileCode />}
          title="No policies yet"
          description="A policy says which agent actions Guard allows, blocks or sends to a person for approval. Create one in the terminal, then review and sign it here."
          command="kestiro guard policy show"
        />
      }
    >
      {(xs) => (
        <div className="flex flex-col gap-2">
          <p className="text-label font-normal text-text-2">A local policy can only tighten the global one. A policy that is not signed runs in monitor mode only.</p>
          <div className="overflow-x-auto">
            <DataTable aria-label="Policies" rows={xs} columns={columns} getRowId={(p) => p.id} onRowOpen={(p) => navigate(`/agents/policies/${encodeURIComponent(p.id)}`)} height="auto" className={POLICY_TABLE_MIN_WIDTH} />
          </div>
        </div>
      )}
    </QueryState>
    </div>
  );
}

/* ------------------------------------------------------------ editor */

export function PolicyEditor() {
  const { id } = useParams();
  const q = usePolicy(id);
  usePageTitle(q.data ? policyName(q.data) : "Policy");
  return (
    <div className="flex flex-col gap-4">
      <BackLink to="/agents/policies">All policies</BackLink>
      <QueryState query={q} loadingLabel="Loading the policy" errorTitle="Could not load this policy" what="this policy">
        {(p) => <Editor key={`${p.id}-${p.version}`} policy={p} />}
      </QueryState>
    </div>
  );
}

/** Move the caret to a line of the textarea and scroll it into view. */
function goToLine(el: HTMLTextAreaElement | null, line: number, column = 1) {
  if (!el) return;
  const lines = el.value.split("\n");
  let pos = 0;
  for (let i = 0; i < Math.min(line - 1, lines.length); i++) pos += (lines[i]?.length ?? 0) + 1;
  pos += Math.max(0, column - 1);
  el.focus();
  el.setSelectionRange(pos, pos);
  const lineHeight = parseFloat(getComputedStyle(el).lineHeight) || 18;
  el.scrollTop = Math.max(0, (line - 3) * lineHeight);
}

function LintResults({ result, stale, onGoTo }: { result: PolicyLintResult | null; stale: boolean; onGoTo: (line: number, column?: number) => void }) {
  if (!result) return <p className="text-label font-normal text-text-2">Checking the policy…</p>;
  const errors = result.issues.filter((i) => i.severity === "error").length;
  const warnings = result.issues.length - errors;
  return (
    <div className="flex flex-col gap-2" aria-live="polite">
      <p className="inline-flex items-center gap-1.5 text-body-sm font-medium text-text">
        {result.valid ? <CircleCheck aria-hidden className="size-4 text-success" /> : <XCircle aria-hidden className="size-4 text-critical" />}
        {result.valid ? "No errors" : plural(errors, "error")}
        {warnings > 0 ? ` · ${plural(warnings, "warning")}` : ""}
        {result.rules !== undefined ? ` · ${plural(result.rules, "rule")}` : ""}
        {stale ? <span className="font-normal text-text-2"> · checking your latest change…</span> : null}
      </p>
      {result.issues.length > 0 ? (
        <ul aria-label="Problems in the policy" className="flex flex-col gap-1">
          {result.issues.map((i, n) => (
            <li key={n} className="flex items-start gap-2 text-body-sm">
              {i.severity === "error" ? <XCircle aria-hidden className="mt-0.5 size-3.5 shrink-0 text-critical" /> : <AlertTriangle aria-hidden className="mt-0.5 size-3.5 shrink-0 text-medium" />}
              <span className="sr-only">{i.severity === "error" ? "Error" : "Warning"}:</span>
              <span className="min-w-0 flex-1 text-text">
                {i.message}
                {i.rule_id ? <span className="font-mono text-[12px] text-text-2"> ({i.rule_id})</span> : null}
              </span>
              {i.line ? (
                <Button size="sm" variant="ghost" onClick={() => onGoTo(i.line!, i.column)}>
                  Line {i.line}
                </Button>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

function Editor({ policy: p }: { policy: Policy }) {
  const toast = useToast();
  const lint = useLintPolicy();
  const save = useSavePolicy();
  const sign = useSignPolicy();
  const [yaml, setYaml] = React.useState(p.yaml);
  const [lintResult, setLintResult] = React.useState<PolicyLintResult | null>(null);
  const [lintedYaml, setLintedYaml] = React.useState<string | null>(null);
  const [lintError, setLintError] = React.useState<string | null>(null);
  const [saveOpen, setSaveOpen] = React.useState(false);
  const [signOpen, setSignOpen] = React.useState(false);
  const [conflict, setConflict] = React.useState(false);
  const area = React.useRef<HTMLTextAreaElement>(null);
  const dirty = yaml !== p.yaml;
  const lintRef = React.useRef(lint.mutateAsync);
  lintRef.current = lint.mutateAsync;

  // Check the YAML 600 ms after the last edit (and once on open), with the server's linter.
  React.useEffect(() => {
    const t = window.setTimeout(async () => {
      try {
        const r = await lintRef.current(yaml);
        setLintResult(r);
        setLintedYaml(yaml);
        setLintError(null);
      } catch (e) {
        setLintError(describeError(e).title);
      }
    }, lintedYaml === null ? 0 : 600);
    return () => window.clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [yaml]);

  const hasErrors = lintResult ? !lintResult.valid : false;
  const lines = yaml.split("\n").length;

  return (
    <>
      <PageHeader
        title={policyName(p)}
        description={`Version ${p.version} · updated ${absoluteTime(p.updated_at)}${p.updated_by ? ` by ${p.updated_by}` : ""}`}
        meta={
          <span className="inline-flex flex-wrap items-center gap-2">
            <SignedBadge policy={p} />
            <Badge tone="outline">Runs as {modeWords[p.effective_mode].label.toLowerCase()}</Badge>
          </span>
        }
        actions={
          <>
            <Button disabled={!dirty || hasErrors} onClick={() => setSaveOpen(true)}>
              Save as version {p.version + 1}
            </Button>
            <Button variant="primary" icon={<FileSignature aria-hidden />} disabled={dirty || p.signed || hasErrors} onClick={() => setSignOpen(true)}>
              {p.signed ? `Version ${p.version} is signed` : `Sign version ${p.version}`}
            </Button>
          </>
        }
      />
      {!p.signed ? (
        <Banner tone="warn" title="Not signed, so it runs in monitor mode only">
          Guard records what this policy would block but blocks nothing until someone signs it. {dirty ? "Save your changes first: only a saved version can be signed." : ""}
        </Banner>
      ) : null}
      {conflict ? (
        <Banner tone="danger" title="Someone saved a newer version while you were editing" action={<Button size="sm" onClick={() => window.location.reload()}>Load the newer version</Button>}>
          Your text is still here. Copy what you need, then load the newer version.
        </Banner>
      ) : null}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1fr)_380px]">
        <Card as="section" aria-labelledby="policy-yaml" className="flex min-w-0 flex-col gap-2">
          <h2 id="policy-yaml" className="text-subheading text-text">
            Policy file
          </h2>
          <Field label="Policy YAML" description={`${plural(lines, "line")}. Checked as you type. Rules match in order; the first match wins.`}>
            <Textarea
              ref={area}
              mono
              spellCheck={false}
              autoCapitalize="off"
              autoCorrect="off"
              rows={Math.min(28, Math.max(12, lines + 1))}
              value={yaml}
              onChange={(e) => setYaml(e.target.value)}
              onKeyDown={(e) => {
                // Tab inserts two spaces (YAML indentation); Escape then Tab leaves the editor.
                if (e.key === "Tab" && !e.shiftKey && !e.altKey && !e.ctrlKey && !e.metaKey && e.currentTarget.dataset.escaped !== "1") {
                  e.preventDefault();
                  const el = e.currentTarget;
                  const { selectionStart: a, selectionEnd: b } = el;
                  const next = `${yaml.slice(0, a)}  ${yaml.slice(b)}`;
                  setYaml(next);
                  requestAnimationFrame(() => el.setSelectionRange(a + 2, a + 2));
                }
                e.currentTarget.dataset.escaped = e.key === "Escape" ? "1" : "0";
              }}
              className="min-h-[280px] text-[12.5px] leading-[18px]"
            />
          </Field>
          <p className="text-label font-normal text-text-2">Tab indents by two spaces. Press Escape, then Tab, to move on.</p>
          {dirty ? (
            <div>
              <Button variant="ghost" size="sm" onClick={() => setYaml(p.yaml)}>
                Discard changes
              </Button>
            </div>
          ) : null}
        </Card>
        <Card as="section" aria-labelledby="policy-check" className="flex min-w-0 flex-col gap-2">
          <h2 id="policy-check" className="text-subheading text-text">
            Check
          </h2>
          {lintError ? <p className="text-body-sm text-critical">Could not check the policy: {lintError}</p> : null}
          <LintResults result={lintResult} stale={lintedYaml !== yaml} onGoTo={(l, c) => goToLine(area.current, l, c)} />
        </Card>
      </div>
      <ReasonDialog
        open={saveOpen}
        onOpenChange={setSaveOpen}
        title={`Save as version ${p.version + 1}?`}
        description="The new version takes effect for new calls right away. It runs in monitor mode until it is signed."
        label="What changed"
        hint="Kept with the version and in the audit log."
        optional
        confirmLabel={`Save version ${p.version + 1}`}
        confirmingLabel="Saving…"
        onConfirm={async (reason) => {
          try {
            await save.mutateAsync({ id: p.id, yaml, base_version: p.version, reason: reason || undefined });
            toast.show({ tone: "success", title: `Saved version ${p.version + 1}`, description: "Sign it to let it enforce." });
          } catch (e) {
            if (isApiError(e) && e.kind === "conflict") {
              setConflict(true);
              setSaveOpen(false);
              return;
            }
            throw e;
          }
        }}
      />
      <ConfirmDialog
        open={signOpen}
        onOpenChange={setSignOpen}
        tone="primary"
        title={`Sign version ${p.version} of ${policyName(p).toLowerCase()}?`}
        description="Signing uses this computer's signing key. Agents set to enforce then block what this version denies and send what needs a person for approval."
        undoNote="To stop enforcing, save a new version or switch the agents back to monitor."
        confirmLabel={`Sign version ${p.version}`}
        confirmingLabel="Signing…"
        onConfirm={async () => {
          try {
            await sign.mutateAsync({ id: p.id, version: p.version });
            toast.show({ tone: "success", title: `Signed version ${p.version}`, description: "Agents set to enforce now use it." });
          } catch (e) {
            const d = describeError(e);
            toast.show({ tone: "error", title: isApiError(e) && e.kind === "conflict" ? "A newer version exists" : d.title, description: d.detail });
          }
        }}
      />
    </>
  );
}
