import { beforeAll, describe, expect, it } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { configure } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderApp, warmPages } from "./render";
import { fakeApi } from "./server";
import { page, statusFixture } from "./fixtures";
import { baseRoutes, diffFixture, fixFixture, testRunFixture } from "./find-fixtures";
import { splitDiff } from "../src/features/fixes/fixWords";
import type { Fix, FixProposal, FixRules, FixSummary, PullRequest } from "../src/api/types";

const summary: FixSummary = { id: "fix_1", finding_uid: "f_12", finding_id: "KST-12", finding_title: "SQL injection in /orders", status: "pr_opened", pr: { url: "https://github.com/acme/pay/pull/41", number: 41, state: "open" }, created_at: "2026-12-20T09:20:00Z" };

const proposal: FixProposal = { host: "github", host_name: "GitHub", request: "pull request", repo: "acme/pay", account: "dana", branch: "kestiro/fix-KST-12", onto: "main", title: "Fix KST-12: SQL injection in /orders", draft: true };

const running: Fix = {
  ...fixFixture,
  status: "testing",
  actions: [],
  chosen_candidate: undefined,
  steps: [
    { n: 1, kind: "baseline", title: "Run the project's tests on the unchanged code", state: "done", started_at: "2026-12-20T09:20:00Z", ended_at: "2026-12-20T09:20:09Z", tests: { passed: 41, failed: 0, skipped: 1 } },
    { n: 2, kind: "tests", title: "Candidate 1: run the project's tests", state: "running", candidate: 1, started_at: "2026-12-20T09:20:09Z" },
  ],
};

const merged: Fix = {
  ...fixFixture,
  status: "merged",
  origin: "advisory",
  package: "lodash 4.17.21",
  actions: ["undo"],
  pr: { url: "https://gitlab.com/acme/pay/-/merge_requests/7", number: 7, state: "merged", request_name: "merge request", host_name: "GitLab", repo: "acme/pay", branch: "kestiro/fix-KST-12", base: "main", checks: { state: "passed", items: [{ name: "unit tests", state: "passed" }] } },
  merge: { state: "merged", text: "Kestiro merged it: every rule was met", checked_at: "2026-12-20T10:00:00Z", conditions: [{ key: "tests", text: "The project's tests ran and passed", ok: true }] },
  production: { check_id: "dep_1", state: "fixed", text: "Fixed in production", environment: "production", at: "2026-12-20T11:00:00Z" },
  history: [{ at: "2026-12-20T10:00:00Z", actor: "kestiro", kind: "merged", text: "Merged the fix for KST-12" }],
  candidates: [
    {
      ...fixFixture.candidates[0]!,
      shown_by: "own_check",
      proof_after: "blocked",
      shown_text: "Kestiro's own check finds the flaw before the change and not after it",
      review: { model: "openai:gpt", score: 0.9, approved: true, stops_working: ["Names in a folder, such as sub/a.txt, are refused."] },
      linters: [{ tool: "eslint", command: "npx eslint .", state: "passed" }],
      upgrade: { ecosystem: "npm", name: "lodash", from: "4.17.20", to: "4.17.21", direct: true, breaking: false, notes: { releases: [{ version: "4.17.21", changes: ["Fix command injection"] }] } },
    },
    { ...fixFixture.candidates[1]!, proof_after: "not_run", discarded: "the reviewer did not approve it: the quotes are not escaped", review: { model: "openai:gpt", score: 0.6, approved: false, objection: "The quotes are not escaped." } },
  ],
};

/** A fix that the POST changes for every later read, as the server does. */
function changing(path: string, before: Fix, after: Fix) {
  let now = before;
  return { "GET fixes/fix_1": () => ({ body: now }), [`POST fixes/fix_1/${path}`]: () => ({ body: (now = after) }) };
}

const rules: FixRules = {
  project_id: "prj_1", auto_merge: false, environment: "production", allow_production: false, kinds: ["patch_upgrades"], min_review: 0.8, two_person: false, max_open_pull_requests: 5, lowest_review: 0.8, text: "Kestiro merges nothing by itself.", history: [],
};

function routes(over: Record<string, unknown> = {}) {
  return baseRoutes({
    "GET status": statusFixture({ project: { id: "prj_1", name: "pay" } }),
    "GET fixes": page([summary]),
    "GET fixes/fix_1": { body: fixFixture },
    "GET fixes/fix_1/candidates/1/diff": { text: diffFixture },
    "GET fixes/fix_1/candidates/2/diff": { text: diffFixture.split("diff --git").slice(0, 2).join("diff --git") },
    "GET fixes/fix_1/candidates/1/tests": { body: testRunFixture },
    ...over,
  });
}

// Pages load lazily and the suite runs in parallel: allow 5 s for the first render.
configure({ asyncUtilTimeout: 5000 });
// Load the lazy page modules once, so the first test does not time out on the import.
beforeAll(() => warmPages("fixes"), 60_000);

describe("fixes", () => {
  it("splits a multi-file diff into one diff per file", () => {
    const files = splitDiff(diffFixture);
    expect(files).toHaveLength(2);
    expect(files[1]).toContain("orders.test.ts");
  });

  it("lists fixes with their status in words and the pull request link", async () => {
    fakeApi(routes());
    renderApp("/fixes");
    const table = await screen.findByRole("grid", { name: "Fixes" });
    expect(within(table).getByText("Pull request open")).toBeInTheDocument();
    expect(within(table).getByRole("link", { name: /#41/ })).toHaveAttribute("href", "https://github.com/acme/pay/pull/41");
  });

  it("says what fills the page when there are no fixes", async () => {
    fakeApi(routes({ "GET fixes": page([]) }));
    renderApp("/fixes");
    expect(await screen.findByRole("heading", { name: "No fixes yet" })).toBeInTheDocument();
    expect(screen.getByText("kestiro fix --help")).toBeInTheDocument();
  });

  for (const theme of ["dark", "light"] as const) {
    it(`list and detail have no accessibility violations (${theme})`, async () => {
      fakeApi(routes());
      const r = renderApp("/fixes", theme);
      await screen.findByRole("grid", { name: "Fixes" });
      await expectNoAxeViolations();
      r.unmount();
      renderApp("/fixes/fix_1", theme);
      await screen.findByText("src/api/orders.test.ts");
      await expectNoAxeViolations();
    });
  }

  it("shows candidates, the diff per file, and tests before and after", async () => {
    fakeApi(routes());
    renderApp("/fixes/fix_1");
    expect(await screen.findByRole("heading", { level: 1, name: "Fix for KST-12" })).toBeInTheDocument();
    const group = screen.getByRole("radiogroup", { name: "Candidate to review" });
    expect(within(group).getByRole("radio", { name: /Candidate 1 \(best\)/ })).toBeChecked();
    expect(within(group).getByText("Proof now fails: the attack is blocked")).toBeInTheDocument();
    expect(await screen.findByText("src/api/orders.ts")).toBeInTheDocument();
    expect(screen.getByText("src/api/orders.test.ts")).toBeInTheDocument();

    const user = userEvent.setup();
    await user.click(screen.getByRole("tab", { name: "Tests" }));
    expect(await screen.findByText("41 passed, 1 failed, 1 skipped")).toBeInTheDocument();
    expect(screen.getByText("42 passed, 0 failed, 1 skipped")).toBeInTheDocument();
    const grid = screen.getByRole("grid", { name: "Test results" });
    expect(within(grid).getByRole("columnheader", { name: "Before the fix" })).toBeInTheDocument();
    const row = within(grid).getByText("rejects injection").closest("tr")!;
    expect(within(row).getByText("Failed")).toBeInTheDocument();
    expect(within(row).getByText("Passed")).toBeInTheDocument();
  });

  it("asks before it opens a pull request, and says where it goes", async () => {
    const pr: PullRequest = { url: "https://github.com/acme/pay/pull/41", number: 41, state: "open", draft: true, request_name: "pull request" };
    const api = fakeApi(routes({ "GET fixes/fix_1/proposal": { body: proposal }, ...changing("pull-request", fixFixture, { ...fixFixture, status: "pr_opened", pr, actions: ["refresh", "undo"] }) }));
    renderApp("/fixes/fix_1");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Open a pull request" }));
    const dialog = await screen.findByRole("dialog", { name: "Open a pull request?" });
    expect(await within(dialog).findByText("acme/pay on GitHub")).toBeInTheDocument();
    expect(within(dialog).getByText("dana")).toBeInTheDocument();
    expect(api.calls.some((c) => c.method === "POST")).toBe(false);
    await expectNoAxeViolations();
    await user.click(within(dialog).getByRole("button", { name: "Open a draft pull request" }));
    await waitFor(() => expect(api.calls.some((c) => c.path === "fixes/fix_1/pull-request")).toBe(true));
    expect(api.calls.find((c) => c.path === "fixes/fix_1/pull-request")!.body).toEqual({ candidate_no: 1 });
    expect(await screen.findByText("Opened pull request #41")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /View pull request #41/ })).toHaveAttribute("href", pr.url);
  });

  it("links to the connectors when the code host is not connected", async () => {
    fakeApi(routes({ "GET fixes/fix_1/proposal": { body: { ...proposal, account: undefined, host_name: "GitLab", request: "merge request", connect: "gitlab", problem: "this project is on GitLab, and no account for it is connected" } } }));
    renderApp("/fixes/fix_1");
    fireEvent.click(await screen.findByRole("button", { name: "Open a pull request" }));
    const dialog = await screen.findByRole("dialog");
    expect(await within(dialog).findByText("GitLab is not connected")).toBeInTheDocument();
    expect(within(dialog).getByRole("link", { name: "Connect GitLab" })).toHaveAttribute("href", "/extensions?view=connectors");
    expect(within(dialog).getByRole("button", { name: "Open a draft merge request" })).toHaveAttribute("aria-disabled", "true");
  });

  it("keeps the dialog open with the reason when the code host refuses", async () => {
    fakeApi(routes({ "GET fixes/fix_1/proposal": { body: proposal }, "POST fixes/fix_1/pull-request": { status: 409, body: { title: "Conflict", status: 409, code: "conflict", detail: "The branch exists on GitHub already." } } }));
    renderApp("/fixes/fix_1");
    fireEvent.click(await screen.findByRole("button", { name: "Open a pull request" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(await within(dialog).findByRole("button", { name: "Open a draft pull request" }));
    expect(await within(dialog).findByText("The branch exists on GitHub already.")).toBeInTheDocument();
  });

  it("shows when opening the pull request waits for an approval", async () => {
    fakeApi(routes({ "GET fixes/fix_1": { body: { ...fixFixture, status: "waiting_for_approval", approval_id: "apr_1" } } }));
    renderApp("/fixes/fix_1");
    expect(await screen.findByText("Waiting for approval to open the pull request")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open the approval" })).toHaveAttribute("href", "/approvals/apr_1");
  });

  it("shows every step of a running fix, and nothing to click yet", async () => {
    fakeApi(routes({ "GET fixes/fix_1": { body: running } }));
    renderApp("/fixes/fix_1");
    const steps = await screen.findByRole("list", { name: "Steps of this fix" });
    expect(within(steps).getAllByRole("listitem")).toHaveLength(2);
    expect(within(steps).getByText("41 tests passed, 0 failed, 1 skipped")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Open a pull request" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Undo this fix" })).toBeNull();
    await expectNoAxeViolations();
  });

  it("shows why a candidate was refused, and what stops working for users", async () => {
    fakeApi(routes({ "GET fixes/fix_1": { body: merged } }));
    renderApp("/fixes/fix_1");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("tab", { name: "Review" }));
    expect(await screen.findByText("Names in a folder, such as sub/a.txt, are refused.")).toBeInTheDocument();
    expect(screen.getByText("npx eslint .")).toBeInTheDocument();
    expect(screen.getByText("Read the release notes of 1 version")).toBeInTheDocument();
    await expectNoAxeViolations();
    await user.click(screen.getByRole("radio", { name: /Candidate 2/ }));
    expect(await screen.findByText("This candidate cannot be used")).toBeInTheDocument();
    expect(screen.getByText("The quotes are not escaped.")).toBeInTheDocument();
  });

  for (const theme of ["dark", "light"] as const) {
    it(`shows the merge, the checks and the result after the deploy (${theme})`, async () => {
      fakeApi(routes({ "GET fixes/fix_1": { body: merged } }));
      renderApp("/fixes/fix_1", theme);
      expect(await screen.findByRole("heading", { name: "Merge request" })).toBeInTheDocument();
      expect(screen.getByText("Your project's checks: passed")).toBeInTheDocument();
      expect(screen.getByText("Kestiro merged it: every rule was met")).toBeInTheDocument();
      expect(screen.getByText("Fixed in production")).toBeInTheDocument();
      expect(screen.getByText("Started by a new advisory")).toBeInTheDocument();
      // A check that finds nothing is not an attack that was blocked.
      expect(screen.getByText("Kestiro's own check does not find the flaw any more")).toBeInTheDocument();
      expect(screen.queryByText(/the attack is blocked/)).toBeNull();
      await expectNoAxeViolations();
    });
  }

  it("takes a merged fix back with one click and one question", async () => {
    const pr: PullRequest = { url: "https://gitlab.com/acme/pay/-/merge_requests/8", number: 8, state: "open", request_name: "merge request" };
    const api = fakeApi(routes(changing("undo", merged, { ...merged, actions: ["refresh"], undo: { kind: "revert_pull", by: "dana", at: "2026-12-20T12:00:00Z", text: "Merge request #8 takes the fix back when you merge it", pr } })));
    renderApp("/fixes/fix_1");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Undo this fix" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Undo this fix?" }).catch(() => screen.getByRole("dialog", { name: "Undo this fix?" }));
    expect(within(dialog).getByText(/opens a merge request that puts the files back/)).toBeInTheDocument();
    expect(api.calls.some((c) => c.method === "POST")).toBe(false);
    await user.click(within(dialog).getByRole("button", { name: "Undo this fix" }));
    expect(await screen.findByText("This fix is being taken back")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Merge request #8/ })).toHaveAttribute("href", pr.url);
  });

  it("asks a second time before the rules allow more", async () => {
    const api = fakeApi(routes({
      "GET projects/prj_1/fix-rules": { body: rules },
      "PUT projects/prj_1/fix-rules": (c: { body: unknown }) =>
        (c.body as { confirmed?: boolean }).confirmed
          ? { body: { ...rules, auto_merge: true, environment: "staging", updated_at: "2026-12-20T12:00:00Z" } }
          : { status: 409, body: { title: "Conflict", status: 409, code: "conflict", detail: "This lets Kestiro do more by itself. Confirm it first.", errors: [{ field: "confirmed", message: "Merge fixes automatically." }] } },
    }));
    renderApp("/fixes");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Rules for fixes" }));
    const dialog = await screen.findByRole("dialog", { name: "Rules for fixes" });
    const merge = await within(dialog).findByRole("switch", { name: /Merge fixes that meet every rule/ });
    expect(merge).not.toBeChecked();
    await user.click(merge);
    const score = within(dialog).getByRole("textbox", { name: /Lowest review score/ });
    await user.clear(score);
    await user.type(score, "50");
    expect(within(dialog).getByRole("button", { name: "Save the rules" })).toHaveAttribute("aria-disabled", "true");
    await user.clear(score);
    await user.type(score, "90");
    await expectNoAxeViolations();
    await user.click(within(dialog).getByRole("button", { name: "Save the rules" }));
    expect(await within(dialog).findByText("Merge fixes automatically.")).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Yes, allow this" }));
    expect(await screen.findByText("Saved the rules")).toBeInTheDocument();
    const puts = api.calls.filter((c) => c.method === "PUT");
    expect(puts).toHaveLength(2);
    expect(puts[0]!.body).toMatchObject({ auto_merge: true, min_review: 0.9 });
    expect(puts[0]!.body).not.toHaveProperty("confirmed");
    expect(puts[1]!.body).toMatchObject({ confirmed: true });
  });

  it("checks a deploy and shows which flaws are still there", async () => {
    const job = { id: "job_1", kind: "deploy_check", status: "done", created_at: "2026-12-20T11:00:00Z" };
    const check = { id: "dep_1", project_id: "prj_1", finding_uid: "f_12", finding_id: "KST-12", finding_title: "SQL injection in /orders", method: "code", commit: "abc", state: "still_there", label: "Still in the deployed version", detail: "The test still shows the flaw.", reopened: true, finding_status: "open", by: "dana", at: "2026-12-20T11:00:05Z" };
    const api = fakeApi(routes({
      "GET assets": page([]),
      "POST deploy-checks": { status: 202, body: job },
      "GET jobs/job_1": { body: job },
      "GET deploy-checks": page([check, { ...check, id: "dep_0", finding_id: "KST-3", at: "2026-12-01T11:00:05Z" }]),
    }));
    renderApp("/fixes");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Check a deploy" }));
    const dialog = await screen.findByRole("dialog", { name: "Check a deploy" });
    expect(within(dialog).getByRole("button", { name: "Check it now" })).toHaveAttribute("aria-disabled", "true");
    await user.type(within(dialog).getByRole("textbox", { name: /Deployed commit/ }), "abc");
    await expectNoAxeViolations();
    await user.click(within(dialog).getByRole("button", { name: "Check it now" }));
    const list = await within(dialog).findByRole("list", { name: "Results of this check" });
    expect(within(list).getByText("Still in the deployed version")).toBeInTheDocument();
    expect(within(list).getByText("The finding is open again.")).toBeInTheDocument();
    expect(within(list).queryByText("KST-3")).toBeNull();
    expect(api.calls.find((c) => c.path === "deploy-checks" && c.method === "POST")!.body).toEqual({ project_id: "prj_1", commit: "abc" });
  });
});
