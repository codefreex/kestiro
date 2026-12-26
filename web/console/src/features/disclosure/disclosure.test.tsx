import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { configure, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router";
import { expectNoAxeViolations, renderWithProviders, warmPages } from "../../../test/render";
import { fakeApi } from "../../../test/server";
import { ApprovalItem } from "../approvals/ApprovalItem";
import type { Approval } from "../../api";
import type { DisclosureCopy, DisclosureLedger, DisclosureOverview, DisclosurePlatformLine, DisclosureProgram, DisclosureReport, DisclosureView } from "./api";
import DisclosurePage from "./DisclosurePage";
import { acceptedText, daysLeft, logText } from "./words";

configure({ asyncUtilTimeout: 5000 });
beforeAll(() => warmPages("disclosure"));
afterEach(() => vi.unstubAllGlobals());

/* ------------------------------------------------------------------ test data */

const now = Date.now();
const at = (days: number) => new Date(now + days * 86_400_000).toISOString();
const acceptance = { since: at(-30), counted: 0, accepted: 0, rate: 0, enough: false };
const ledger: DisclosureLedger = { findings: [], cves: 0, projects: 0, fixes_sent: 0, fixed: 0 };

const github: DisclosurePlatformLine = {
  id: "github",
  name: "GitHub maintainers",
  import: "page",
  import_note: "Read from the repository's security policy.",
  channel: "advisory",
  submit_note: "Sent as a private vulnerability report with your own GitHub account when you confirm.",
  outcomes_read: true,
  needs_key: true,
  key_help: "A GitHub token that may write repository security advisories.",
  connected: false,
  bounty: false,
  severity_scale: "CVSS 4.0",
  cap: { platform: "github", limit: 3, earned: 3, used: 1 },
  acceptance,
  sent: 1,
};

const hackerone: DisclosurePlatformLine = { ...github, id: "hackerone", name: "HackerOne", import: "api", import_note: "Read with your HackerOne API token.", channel: "api", connected: true, bounty: true, cap: { platform: "hackerone", limit: 3, earned: 3, used: 0 } };

function overview(over: Partial<DisclosureOverview> = {}): DisclosureOverview {
  return {
    on: true,
    programmes: 1,
    programmes_changed: 0,
    reports: { review: 1 },
    acceptance,
    platforms: [hackerone, github],
    pauses: [],
    next: [],
    ledger,
    mail_channel: "",
    mail_channels: [{ id: "nch_1", name: "Work mail" }],
    public_folder: "/home/pat/.kestiro/disclosure/public",
    ...over,
  };
}

const programme: DisclosureProgram = {
  id: "prg_1",
  platform: "hackerone",
  handle: "acme",
  name: "Acme",
  url: "https://hackerone.com/acme",
  state: "active",
  rules: {
    automation: { answer: "yes", quote: "Automated scanning with a declared user agent is welcome.", by: "pat" },
    ai_reports: { answer: "unknown" },
    publish: { answer: "unknown" },
    safe_harbour: "full",
    safe_harbour_quote: "We will not pursue legal action for good faith research.",
    rate_per_second: 5,
  },
  scope: [
    { kind: "wildcard", value: "*.acme.example", in_scope: true, max_severity: "critical" },
    { kind: "url", value: "pay.acme.example", in_scope: false },
  ],
  source: "api",
  synced_at: at(0),
  created_at: at(-3),
  created_by: "pat",
  updated_at: at(0),
};

const report: DisclosureReport = {
  id: "rpt_1",
  copy_id: "cpy_1",
  program_id: "prg_2",
  finding_id: "1",
  finding_uid: "fnd_1",
  platform: "github",
  channel: "advisory",
  state: "review",
  kind: "code",
  severity: "high",
  found_severity: "high",
  confidence: 0.95,
  cvss: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
  cwe: "CWE-78",
  rule_id: "kestiro.js.command-injection",
  file: "src/run.js",
  line: 2,
  repo: "https://github.com/acme/leftish",
  draft: { title: "Command injection in leftish", summary: "The name goes into a shell command.", impact: "Runs commands.", steps: "1. Call run().", proof: "KESTIRO-PROOF-1", fix: "Use execFile." },
  evidence: { folder: "proof", key_id: "k1", checked_at: at(-1) },
  patch: { diff: "--- a/src/run.js\n+++ b/src/run.js\n@@ -1 +1 @@\n-exec('ls ' + name)\n+execFile('ls', [name])\n", test_path: "test/run.test.js", failed_before: true, passed_after: true },
  duplicate: { checked_at: at(0), score: 0.6, matches: [{ source: "advisories", ref: "GHSA-aaaa", title: "Another flaw in leftish", url: "https://github.com/advisories/GHSA-aaaa", score: 0.6, why: "The same project and weakness." }], checked: ["public advisories", "your reports"] },
  created_at: at(-1),
  updated_at: at(0),
};

function view(over: Partial<DisclosureReport> = {}, more: Partial<DisclosureView> = {}): DisclosureView {
  return {
    report: { ...report, ...over },
    program: { ...programme, id: "prg_2", platform: "github", name: "acme/leftish" },
    outgoing: { channel: "advisory", to: "acme/leftish", title: "Command injection in leftish", body: "## Summary\nThe name goes into a shell command." },
    digest: "d1",
    checks: [
      { id: "proof", title: "Reproduced, with a signed proof", ok: true, detail: "The signature matches." },
      { id: "scope", title: "Inside the programme's scope", ok: true, detail: "acme/leftish takes private reports." },
      { id: "read", title: "Read by you", ok: false, detail: "Nobody has read it yet.", late: true },
    ],
    ready: true,
    can_send: false,
    publish: { allowed: false, why: "There is no fix yet." },
    ...more,
  };
}

const proof = {
  rule_id: "kestiro.js.command-injection",
  title: "Command injection",
  label: "verified",
  proof: "valid",
  steps: [
    { n: 1, title: "The test that shows it" },
    { n: 2, title: "What the test printed", response_excerpt: "KESTIRO-PROOF-1" },
  ],
};

const list = <T,>(...items: T[]) => ({ body: { items, next_cursor: null } });
const confirmation = { status: 403, body: { title: "Confirm with your device", status: 403, code: "device_confirmation", approval_id: "apr_1" } };

function show(path: string) {
  return renderWithProviders(
    <main>
      <Routes>
        <Route path="/disclosure/*" element={<DisclosurePage />} />
      </Routes>
    </main>,
    { path },
  );
}

/* ------------------------------------------------------------------ tests */

describe("Disclosure overview", () => {
  it("is off at first and says what it does before a person turns it on", async () => {
    let on = false;
    const srv = fakeApi({
      "GET disclosure": () => ({ body: overview({ on, reports: {}, programmes: 0 }) }),
      "POST disclosure/on": () => {
        on = true;
        return { body: overview() };
      },
    });
    show("/disclosure");
    expect(await screen.findByText("You send, Kestiro prepares")).toBeInTheDocument();
    await expectNoAxeViolations();
    await userEvent.click(screen.getByRole("button", { name: "Turn on Disclosure" }));
    expect(await screen.findByText("Waiting for you")).toBeInTheDocument();
    expect(srv.calls.filter((c) => c.method === "POST").map((c) => c.path)).toEqual(["disclosure/on"]);
  });

  it("shows pauses, changed programmes and deadlines", async () => {
    fakeApi({
      "GET disclosure": overview({
        programmes_changed: 1,
        acceptance: { ...acceptance, counted: 12, accepted: 7, rate: 0.58, enough: true },
        pauses: [{ id: "pse_1", scope: "all", kind: "brake", reason: "7 of the last 12 reports were accepted.", paused_at: at(-1), paused_by: "kestiro", liftable_at: at(1) }],
        next: [{ report: "rpt_1", title: "Command injection in leftish", at: at(4.5), days: 5 }],
      }),
    });
    show("/disclosure");
    expect(await screen.findByText("Disclosure is paused")).toBeInTheDocument();
    expect(screen.getByText("1 programme changed")).toBeInTheDocument();
    expect(screen.getByText("7 of 12 accepted")).toBeInTheDocument();
    expect(screen.getByText("5 days left")).toBeInTheDocument();
    await expectNoAxeViolations();
  });

  it("says when it is not available", async () => {
    fakeApi({ "GET disclosure": { status: 503, body: { title: "Disclosure is not available", detail: "Kestiro could not open its files.", status: 503, code: "engine_unavailable" } } });
    show("/disclosure");
    expect(await screen.findByText("Kestiro could not open its files.")).toBeInTheDocument();
  });
});

describe("Review (DSK-010)", () => {
  it("lists what waits and opens a report with proof, checks, known flaws and the fix on one page", async () => {
    const user = userEvent.setup();
    fakeApi({
      "GET disclosure": overview(),
      "GET disclosure/reports": list(report, { ...report, id: "rpt_2", state: "sent" as const, draft: { ...report.draft, title: "Sent already" } }),
      "GET disclosure/reports/rpt_1": view(),
      "GET disclosure/reports/rpt_1/proof": proof,
      "GET disclosure/log": { entries: [{ seq: 1, at: at(-1), actor: "kestiro", kind: "report_drafted", subject: "rpt_1", hash: "h" }], checked: 1, broken: 0 },
    });
    show("/disclosure/review");
    const reports = await screen.findByRole("list", { name: "Reports to read" });
    expect(within(reports).queryByText("Sent already")).toBeNull();
    await user.click(within(reports).getByRole("link", { name: "Command injection in leftish" }));

    expect(await screen.findByText("Inside the programme's scope")).toBeInTheDocument();
    expect(await screen.findByText("Signed proof checks out")).toBeInTheDocument();
    expect(screen.getByText("60 of 100 alike")).toBeInTheDocument();
    expect(screen.getByText("The test test/run.test.js fails without this change and passes with it.")).toBeInTheDocument();
    expect(screen.getByText("Drafted the report")).toBeInTheDocument();
    // One main button, and it does not send.
    const bar = within(screen.getByTestId("report-actions"));
    expect(bar.getByRole("button", { name: "I have read it" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Send/ })).toBeNull();
    await expectNoAxeViolations();
  });

  it("reads, then sends with a confirmation of its own (DSK-005)", async () => {
    const user = userEvent.setup();
    let v = view();
    const srv = fakeApi({
      "GET disclosure/reports/rpt_1": () => ({ body: v }),
      "GET disclosure/reports/rpt_1/proof": proof,
      "GET disclosure/log": { entries: [], checked: 0, broken: 0 },
      "POST disclosure/reports/rpt_1/read": () => {
        v = view({ state: "ready", approval_id: "apr_1" }, { can_send: true });
        return { body: v };
      },
      "POST disclosure/reports/rpt_1/submit": confirmation,
      "POST approvals/apr_1/decide": { body: {} },
    });
    show("/disclosure/reports/rpt_1");
    await user.click(await screen.findByRole("button", { name: "I have read it" }));
    const send = await screen.findByRole("button", { name: "Send to GitHub maintainers" });
    expect(srv.calls.find((c) => c.path.endsWith("/read"))!.body).toEqual({ digest: "d1" });
    expect(srv.calls.some((c) => c.path.endsWith("/submit"))).toBe(false);
    await user.click(send);
    // The first call only asks. Without a confirmation there is no second one.
    await waitFor(() => expect(srv.calls.filter((c) => c.path.endsWith("/submit"))).toHaveLength(1));
    expect((srv.calls.find((c) => c.path.endsWith("/submit"))!.body as { approval_id?: string }).approval_id).toBeUndefined();
    expect(screen.queryByText("Sent the report")).toBeNull();
  });

  it("keeps the send button off and says why when a limit is reached", async () => {
    fakeApi({
      "GET disclosure/reports/rpt_1": view({ state: "ready" }, { can_send: false, send_problem: "3 of 3 reports were sent to GitHub maintainers today. The next one can go tomorrow." }),
      "GET disclosure/reports/rpt_1/proof": proof,
    });
    show("/disclosure/reports/rpt_1");
    expect(await screen.findByText(/3 of 3 reports were sent/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Send to GitHub maintainers" })).toHaveAttribute("aria-disabled", "true");
  });

  it("sends only what was edited", async () => {
    const user = userEvent.setup();
    const srv = fakeApi({
      "GET disclosure/reports/rpt_1": view(),
      "GET disclosure/reports/rpt_1/proof": proof,
      "PATCH disclosure/reports/rpt_1": { body: view({ draft: { ...report.draft, impact: "Runs any command." } }) },
    });
    show("/disclosure/reports/rpt_1");
    await user.click((await screen.findAllByRole("button", { name: "Edit" }))[0]!);
    const impact = await screen.findByLabelText("Impact");
    await user.clear(impact);
    await user.type(impact, "Runs any command.");
    await user.click(screen.getByRole("button", { name: "Save changes" }));
    await waitFor(() => expect(srv.calls.find((c) => c.method === "PATCH")?.body).toEqual({ impact: "Runs any command." }));
  });

  it("follows a sent report: answer, deadline, page", async () => {
    const user = userEvent.setup();
    const sent = { at: at(-2), by: "pat", via: "advisory", to: "acme/leftish", reference: "GHSA-2222", url: "https://github.com/acme/leftish/security/advisories/GHSA-2222", approval_id: "apr_1", device: "dev_1", digest: "d1" };
    const srv = fakeApi({
      "GET disclosure/reports/rpt_1": view({ state: "sent", sent, clock: { deadline_at: at(88) } }),
      "GET disclosure/reports/rpt_1/proof": proof,
      "GET disclosure/reports/rpt_1/preview": { html: "<!doctype html><title>x</title><h1>Command injection in leftish</h1>" },
      "POST disclosure/reports/rpt_1/outcome": { body: view({ state: "closed", sent, outcome: "duplicate" }) },
    });
    show("/disclosure/reports/rpt_1");
    expect(await screen.findByRole("link", { name: "GHSA-2222" })).toHaveAttribute("rel", "noreferrer noopener");
    expect(screen.getByText(/88 days left/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Publish the page" })).toHaveAttribute("aria-disabled", "true");
    expect(screen.getByText("There is no fix yet.")).toBeInTheDocument();
    await expectNoAxeViolations();

    await user.click(screen.getByRole("button", { name: "Look at the page" }));
    const frame = await screen.findByTitle("Public page", { selector: "iframe" } as never);
    expect(frame).toHaveAttribute("sandbox", "");
    await user.keyboard("{Escape}");

    await user.click(await screen.findByRole("button", { name: "Write down the answer" }));
    await user.click(await screen.findByRole("combobox", { name: "Outcome" }));
    await user.click(await screen.findByRole("option", { name: "Duplicate" }));
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect((srv.calls.find((c) => c.path.endsWith("/outcome"))?.body as { outcome: string })?.outcome).toBe("duplicate"));
  });

  it("keeps a first reply without a decision, and offers no reading where nothing can be read (DSK-006)", async () => {
    const user = userEvent.setup();
    const sent = { at: at(-2), by: "pat", via: "email", to: "security@acme.example", approval_id: "apr_1", device: "dev_1", digest: "d1" };
    const srv = fakeApi({
      "GET disclosure/reports/rpt_1": view({ platform: "vendor", channel: "email", state: "sent", sent, clock: { deadline_at: at(88) } }),
      "GET disclosure/reports/rpt_1/proof": proof,
      "POST disclosure/reports/rpt_1/outcome": { body: view({ state: "sent", sent, outcome_note: "Looking into it" }) },
    });
    show("/disclosure/reports/rpt_1");
    await user.click(await screen.findByRole("button", { name: "Write down the answer" }));
    expect(screen.queryByRole("button", { name: "Read again" })).toBeNull();
    expect(await screen.findByRole("button", { name: "Save" })).toHaveAttribute("aria-disabled", "true");
    await user.type(screen.getByLabelText(/Note/), "Looking into it");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(srv.calls.find((c) => c.path.endsWith("/outcome"))?.body).toMatchObject({ outcome: "", note: "Looking into it" }));
  });

  it("lets the person submit where a platform has no interface", async () => {
    const user = userEvent.setup();
    const srv = fakeApi({
      "GET disclosure/reports/rpt_1": view(
        { platform: "bugcrowd", channel: "form", state: "handed", sent: { at: at(0), by: "pat", via: "form", to: "Acme", approval_id: "apr_1", device: "dev_1", digest: "d1" } },
        { outgoing: { channel: "form", to: "Acme", title: "Command injection", body: "", fields: { "Vulnerability details": "The name goes into a shell command." }, submit_url: "https://bugcrowd.com/acme/submit" } },
      ),
      "GET disclosure/reports/rpt_1/proof": proof,
      "POST disclosure/reports/rpt_1/submitted": { body: view({ state: "sent" }) },
    });
    show("/disclosure/reports/rpt_1");
    expect(await screen.findByRole("link", { name: /Open the programme page/ })).toHaveAttribute("href", "https://bugcrowd.com/acme/submit");
    expect(screen.getByText("Vulnerability details")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "I submitted it" }));
    await user.type(await screen.findByLabelText(/Number of the report there/), "a1b2");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(srv.calls.find((c) => c.path.endsWith("/submitted"))?.body).toEqual({ reference: "a1b2", url: "" }));
  });
});

describe("Programmes (DSK-003, GAP-048)", () => {
  it("shows the rules with their words, checks an address and keeps testing off until it is allowed", async () => {
    const user = userEvent.setup();
    const srv = fakeApi({
      "GET disclosure/programmes/prg_1": programme,
      "POST disclosure/programmes/prg_1/check": { body: { target: "https://pay.acme.example", allowed: false, why: "pay.acme.example is on the list of what is not allowed." } },
      "POST disclosure/programmes/prg_1/allow": confirmation,
    });
    show("/disclosure/programmes/prg_1");
    expect(await screen.findByText("Automated scanning with a declared user agent is welcome.")).toBeInTheDocument();
    expect(screen.getByText("Testing not allowed")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Start test" })).toBeNull();
    await user.type(screen.getByLabelText("May this address be tested?"), "https://pay.acme.example");
    await user.click(screen.getByRole("button", { name: "Check" }));
    expect(await screen.findByText("pay.acme.example is on the list of what is not allowed.")).toBeInTheDocument();
    await expectNoAxeViolations();
    await user.click(screen.getByRole("button", { name: "Allow testing" }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Allow testing" }));
    await waitFor(() => expect(srv.calls.find((c) => c.path.endsWith("/allow"))?.body).toMatchObject({ days: 30, quote: programme.rules.automation.quote }));
  });

  it("does not offer to allow a programme that says nothing about automated tests, or that changed", async () => {
    fakeApi({ "GET disclosure/programmes/prg_1": { ...programme, rules: { ...programme.rules, automation: { answer: "unknown" } }, change: { at: at(0), added: [{ kind: "url", value: "new.acme.example", in_scope: true }] } } });
    show("/disclosure/programmes/prg_1");
    expect(await screen.findByText("Added: new.acme.example")).toBeInTheDocument();
    expect(screen.getByText(/Unknown counts as no/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Allow testing" })).toHaveAttribute("aria-disabled", "true");
  });

  it("takes a written policy with what it allows and what it does not (DSK-003)", async () => {
    const user = userEvent.setup();
    const srv = fakeApi({
      "GET disclosure": overview(),
      "GET disclosure/programmes": list(),
      "GET disclosure/programmes/prg_1": { ...programme, source: "manual" },
      "POST disclosure/programmes": { body: { ...programme, source: "manual" } },
    });
    show("/disclosure/programmes");
    await user.click(await screen.findByRole("button", { name: "Add a programme" }));
    await user.click(await screen.findByRole("combobox", { name: "Where from" }));
    await user.click(await screen.findByRole("option", { name: /Write it down/ }));
    await user.type(await screen.findByLabelText("Name"), "Acme");
    await user.type(screen.getByLabelText(/In scope/), "https://shop.acme.example{Enter} *.api.acme.example ");
    await user.type(screen.getByLabelText(/Not allowed/), "dev-*.acme.example");
    await user.click(screen.getByRole("button", { name: "Add programme" }));
    await waitFor(() =>
      expect(srv.calls.find((c) => c.method === "POST")?.body).toEqual({ from: "manual", platform: "vendor", name: "Acme", in_scope: ["https://shop.acme.example", "*.api.acme.example"], out_of_scope: ["dev-*.acme.example"] }),
    );
  });

  it("asks a person to compare a programme it cannot read itself (GAP-048)", async () => {
    const user = userEvent.setup();
    const authorization = { by: "pat", at: at(-3), expires_at: at(27), quote: "Automated scanning is welcome.", safe_harbour: "No legal action.", scope_digest: "d", approval_id: "apr_1", device: "dev_1" };
    const written: DisclosureProgram = { ...programme, source: "manual", authorization, synced_at: at(-2), scope: [...programme.scope, { kind: "other", value: "Our help desk", in_scope: false }] };
    const srv = fakeApi({ "GET disclosure/programmes/prg_1": written, "POST disclosure/programmes/prg_1/sync": { body: { ...written, synced_at: at(0) } } });
    show("/disclosure/programmes/prg_1");
    expect(await screen.findByText("Compare it again")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Read again" })).toBeNull();
    expect(screen.getAllByText(/finds no address in this/)).toHaveLength(1);
    await expectNoAxeViolations();
    await user.click(screen.getByRole("button", { name: "It has not changed" }));
    await user.click(await screen.findByRole("button", { name: "Nothing has changed" }));
    await waitFor(() => expect(srv.calls.find((c) => c.path.endsWith("/sync"))?.body).toEqual({ still_holds: true }));
  });

  it("adds a programme and shows the reason when it cannot be read", async () => {
    const user = userEvent.setup();
    const srv = fakeApi({
      "GET disclosure": overview(),
      "GET disclosure/programmes": list(),
      "POST disclosure/programmes": { status: 409, body: { title: "Kestiro did not do this", detail: "HackerOne did not accept your key.", status: 409, code: "conflict" } },
    });
    show("/disclosure/programmes");
    await user.click(await screen.findByRole("button", { name: "Add a programme" }));
    await user.type(await screen.findByLabelText("Name in the programme's address"), "acme");
    await user.click(screen.getByRole("button", { name: "Add programme" }));
    expect(await screen.findByText("HackerOne did not accept your key.")).toBeInTheDocument();
    expect(srv.calls.find((c) => c.method === "POST")!.body).toEqual({ from: "platform", platform: "hackerone", handle: "acme" });
    expect(screen.getByLabelText("Name in the programme's address")).toHaveValue("acme");
  });
});

describe("Research (DSK-009, GAP-049)", () => {
  const copy: DisclosureCopy = { id: "cpy_1", kind: "code", repo: "https://github.com/acme/leftish", key: "github.com/acme/leftish", state: "done", max_prove: 10, found: 3, tried: 2, proven: 1, reports: ["rpt_1"], held: [{ finding: "2", title: "Weak hash", severity: "low", why: "Not reproduced." }], started_by: "pat", created_at: at(0), updated_at: at(0) };

  it("starts research, shows what it does and stops it", async () => {
    const user = userEvent.setup();
    const srv = fakeApi({
      "GET disclosure": overview(),
      "GET disclosure/programmes": list(programme),
      "GET disclosure/research": list({ ...copy, id: "cpy_2", state: "scanning" as const, reports: [], held: [], found: 0 }, copy),
      "POST disclosure/research": { status: 409, body: { title: "Kestiro did not do this", detail: "This is one of your own projects.", status: 409, code: "conflict" } },
      "POST disclosure/research/cpy_2/stop": { body: {} },
    });
    show("/disclosure/research");
    expect(await screen.findByText("Looking for flaws")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Read the report" })).toHaveAttribute("href", "/disclosure/reports/rpt_1");
    expect(screen.getByText("1 flaw without a report")).toBeInTheDocument();
    await expectNoAxeViolations();
    await user.type(screen.getByLabelText("Address of the project"), "https://github.com/me/shop");
    await user.click(screen.getByRole("button", { name: "Start research" }));
    expect(await screen.findByText("This is one of your own projects.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Stop" }));
    await waitFor(() => expect(srv.calls.some((c) => c.path === "disclosure/research/cpy_2/stop")).toBe(true));
  });
});

describe("Flaws that a run did not try (DSK-002)", () => {
  const copy: DisclosureCopy = { id: "cpy_1", kind: "code", repo: "https://github.com/acme/leftish", key: "github.com/acme/leftish", state: "done", max_prove: 1, found: 3, tried: 1, proven: 0, not_tried: 2, reports: [], started_by: "pat", created_at: at(0), updated_at: at(0),
    held: [{ finding: "1", title: "Command injection", severity: "high", why: "Not reproduced, so it is not reported" }, { finding: "2", title: "Weak hash", severity: "medium", why: "Not tried: this run tries at most 1, the worst first" }, { finding: "3", title: "Open redirect", severity: "medium", why: "Not tried: this run tries at most 1, the worst first" }] };

  it("counts and names them, and says how to try more", async () => {
    const user = userEvent.setup();
    const srv = fakeApi({ "GET disclosure": overview(), "GET disclosure/programmes": list(), "GET disclosure/research": list(copy), "POST disclosure/research": { status: 202, body: { ...copy, id: "cpy_2" } } });
    show("/disclosure/research");
    expect(await screen.findByText("2 not tried")).toBeInTheDocument();
    expect(screen.getByText(/One run tries at most 1 flaw, the worst first\. To try more, start the research again/)).toBeInTheDocument();
    await user.click(screen.getByText("3 flaws without a report"));
    expect(screen.getAllByText("Not tried: this run tries at most 1, the worst first")).toHaveLength(2);
    expect(screen.queryByText(/Only the first/)).toBeNull();
    await expectNoAxeViolations();

    await user.type(screen.getByLabelText("Address of the project"), "https://github.com/acme/leftish");
    await user.type(screen.getByLabelText(/Flaws to try/), "0");
    expect(await screen.findByText("Enter a whole number from 1 to 100.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Start research" })).toHaveAttribute("aria-disabled", "true");
    await user.clear(screen.getByLabelText(/Flaws to try/));
    await user.type(screen.getByLabelText(/Flaws to try/), "25");
    await user.click(screen.getByRole("button", { name: "Start research" }));
    await waitFor(() => expect(srv.calls.find((c) => c.method === "POST")?.body).toEqual({ repo: "https://github.com/acme/leftish", max_prove: 25 }));
  });

  it("says when the list is cut", async () => {
    const held = Array.from({ length: 200 }, (_, i) => ({ finding: String(i), title: `Flaw ${i}`, severity: "medium" as const, why: "Not tried" }));
    fakeApi({ "GET disclosure": overview(), "GET disclosure/programmes": list(), "GET disclosure/research": list({ ...copy, max_prove: 100, not_tried: 400, held }) });
    show("/disclosure/research");
    expect(await screen.findByText("400 not tried")).toBeInTheDocument();
    expect(screen.getByText("Only the first 200 are listed.")).toBeInTheDocument();
    expect(screen.queryByText(/To try more/)).toBeNull();
  });
});

describe("What went wrong on the way out (DSK-005, DSK-011)", () => {
  it("says why the fix was not offered and lets the person try again", async () => {
    const sent = { at: at(-2), by: "pat", via: "advisory", to: "acme/leftish", reference: "GHSA-2222-3333-4444", fork: "acme/leftish-ghsa", approval_id: "a", device: "d", digest: "x" };
    const why = "The fix was not offered: GitHub refused to open the pull request (HTTP 502)";
    fakeApi({
      "GET disclosure": overview(),
      "GET disclosure/reports/rpt_1": view({ state: "sent", sent, clock: { deadline_at: at(80) } }),
      "GET disclosure/reports/rpt_1/proof": proof,
      "GET disclosure/log": { entries: [{ seq: 9, at: at(0), actor: "pat", kind: "fix_offer_failed", subject: "rpt_1", detail: { why }, hash: "h" }], checked: 9, broken: 0 },
    });
    show("/disclosure/reports/rpt_1");
    expect(await screen.findByText("Could not offer the fix")).toBeInTheDocument();
    expect(screen.getByText(why)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Offer the fix as a pull request" })).not.toHaveAttribute("aria-disabled", "true");
  });

  it("counts sends that may have arrived", async () => {
    fakeApi({ "GET disclosure": overview({ platforms: [{ ...github, cap: { platform: "github", limit: 3, earned: 3, used: 2, unclear: 1 } }, hackerone] }), "GET disclosure/log": { entries: [], checked: 0, broken: 0 } });
    show("/disclosure/limits");
    expect(await screen.findByText("1 of them got no clear answer. They may have arrived, so they count.")).toBeInTheDocument();
    expect(screen.getAllByText(/no clear answer/)).toHaveLength(1);
    await expectNoAxeViolations();
  });
});

describe("Limits, tracker and publishing", () => {
  it("shows limits, ends a pause with a reason and never shows a stored key", async () => {
    const user = userEvent.setup();
    const srv = fakeApi({
      "GET disclosure": overview({ pauses: [{ id: "pse_1", scope: "github", kind: "manual", reason: "Holiday", paused_at: at(-1), paused_by: "pat", liftable_at: at(-1) }] }),
      "GET disclosure/log": { entries: [{ seq: 2, at: at(0), actor: "unknown", kind: "refused", subject: "send a report", detail: { why: "Only a person at this console can do this." }, hash: "h" }], checked: 2, broken: 0 },
      "POST disclosure/pauses/pse_1/lift": { body: {} },
      "PUT disclosure/platforms/github/key": { body: overview() },
    });
    show("/disclosure/limits");
    expect(await screen.findByText("Refused an attempt")).toBeInTheDocument();
    expect(screen.getByText("2 entries checked, none changed.")).toBeInTheDocument();
    await expectNoAxeViolations();
    await user.click(screen.getByRole("button", { name: "End the pause" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByRole("textbox"), "Back at work");
    await user.click(within(dialog).getByRole("button", { name: "End the pause" }));
    await waitFor(() => expect(srv.calls.find((c) => c.path.endsWith("/lift"))?.body).toEqual({ reason: "Back at work" }));

    await user.click(await screen.findByRole("button", { name: "Add the key for GitHub maintainers" }));
    const key = await screen.findByLabelText("Key");
    expect(key).toHaveAttribute("type", "password");
    await user.type(key, "a-key-for-the-test");
    await user.click(screen.getByRole("button", { name: "Save key" }));
    await waitFor(() => expect(srv.calls.find((c) => c.path.endsWith("/key"))?.body).toEqual({ key: "a-key-for-the-test" }));
    await waitFor(() => expect(screen.queryByLabelText("Key")).toBeNull());
  });

  it("tracks sent reports with their deadline", async () => {
    const sent = { at: at(-2), by: "pat", via: "advisory", to: "acme/leftish", approval_id: "a", device: "d", digest: "x" };
    fakeApi({ "GET disclosure": overview(), "GET disclosure/reports": list(report, { ...report, id: "rpt_2", state: "sent" as const, sent, clock: { deadline_at: at(9.5) } }) });
    show("/disclosure/tracker");
    const table = await screen.findByRole("grid", { name: "Sent reports" });
    expect(within(table).getAllByRole("link", { name: "Command injection in leftish" })).toHaveLength(1);
    expect(within(table).getAllByText("10 days left").length).toBeGreaterThan(0);
    await expectNoAxeViolations();
  });

  it("lists the public pages and the folder to upload", async () => {
    const page = { slug: "x", title: "Command injection in leftish", severity: "high", cvss: report.cvss, cvss_score: 8.7, project: "leftish", file: "src/run.js", summary: "", impact: "", steps: "", fix: "", reported_at: at(-30), published_at: at(-1), days_to_fix: 12, we_sent_a_fix: true, proof_key: "k", credit: "Kestiro (by Codefreex)", cve: "CVE-2027-0007" };
    fakeApi({ "GET disclosure": overview(), "GET disclosure/reports": list(), "GET disclosure/pages": { ...ledger, findings: [page], cves: 1, projects: 1, fixes_sent: 1, fixed: 1 } });
    show("/disclosure/publishing");
    expect(await screen.findByText("CVE-2027-0007")).toBeInTheDocument();
    expect(screen.getByText("/home/pat/.kestiro/disclosure/public")).toBeInTheDocument();
    await expectNoAxeViolations();
  });
});

describe("Approvals (UI-005)", () => {
  it("shows a report to send with a link to read it", async () => {
    fakeApi({});
    const a = { id: "apr_1", kind: "disclosure", state: "pending", title: "Send this report to acme/leftish", requested_by: { type: "user", id: "pat", name: "pat" }, created_at: at(0), expires_at: at(1), on_timeout: "deny", subject: { type: "disclosure_report", id: "rpt_1", label: "Read the report" } } as unknown as Approval;
    renderWithProviders(<main>{<ApprovalItem approval={a} />}</main>);
    expect(screen.getByRole("link", { name: "Read the report" })).toHaveAttribute("href", "/disclosure/reports/rpt_1");
    expect(screen.getByRole("button", { name: /Approve sending/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Deny sending/ })).toBeInTheDocument();
  });
});

describe("words", () => {
  it("counts days and answers without rounding them up", () => {
    expect(daysLeft(new Date(now + 1000).toISOString(), now)).toBe("1 day left");
    expect(daysLeft(new Date(now).toISOString(), now)).toBe("Due today");
    expect(daysLeft(new Date(now - 2 * 86_400_000).toISOString(), now)).toBe("2 days over");
    expect(acceptedText({ counted: 4, accepted: 4, enough: false })).toBe("4 of 4 accepted, too few to judge");
    expect(logText("report_sent")).toBe("Report sent");
  });
});
