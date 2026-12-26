import { beforeAll, describe, expect, it } from "vitest";
import { configure, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderApp, warmPages } from "../../../../test/render";
import { fakeApi, type Call } from "../../../../test/server";
import { page } from "../../../../test/fixtures";
import { baseRoutes, findingDetail, findingSummary, planFixture, projectFixture, scanFixture } from "../../../../test/find-fixtures";
import type { FindingDetail } from "../../../api/types";
import type { KeyReach, ScanProfile } from "./api";
import { money } from "./Score";

configure({ asyncUtilTimeout: 5000 });
beforeAll(() => warmPages("findings", "scans"), 60_000);

const parts = [
  { name: "base", effect: 5.6, detail: "The flaw by itself: 9.3 out of 10", holds: true },
  { name: "reachable", effect: 1, detail: "Your code can reach it", holds: true },
  { name: "exploited", effect: 0, detail: "No known attacks use it", holds: false },
];
const guide: KeyReach["guide"] = { service: "GitHub", what: "token", automatic: "all", page: "https://github.com/settings/tokens", steps: ["Create a new token.", "Put it where the old one was."] };

function open(detail: Partial<FindingDetail>, over: Record<string, unknown> = {}) {
  const api = fakeApi(
    baseRoutes({
      "GET findings": { ...page([findingSummary(12)]), total: 1 },
      "GET findings/f_12": { body: findingDetail(detail) },
      "GET findings/f_12/key-reach": { body: { answer: null, guide } },
      ...over,
    }),
  );
  renderApp("/findings/f_12");
  return api;
}

describe("priority", () => {
  it("shows both scores, every step, and what a loss would cost", async () => {
    const api = open(
      { context_score: 6.6, cvss: { version: "4.0", vector: "CVSS:4.0/AV:N", score: 9.3, rating: "critical" }, score_parts: parts, money_at_risk: { amount: 1_500_000, currency: "EUR", how: "10,000 records at 150 EUR each", serious: true } },
      { "GET projects/prj_1/impact": { body: { numbers: { currency: "EUR", records: 10000, cost_per_record: 150 }, findings_changed: 0 } }, "PUT projects/prj_1/impact": { body: { numbers: { currency: "EUR", records: 20000, cost_per_record: 150 }, findings_changed: 3 } } },
    );
    const steps = await screen.findByRole("list", { name: "How the priority was worked out" });
    expect(within(steps).getAllByRole("listitem")).toHaveLength(3);
    expect(within(steps).getByText("+1.0")).toBeInTheDocument();
    expect(screen.getByText("CVSS 4.0")).toBeInTheDocument();
    expect(screen.getByText("€1,500,000")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Change the numbers" }));
    const dialog = await screen.findByRole("dialog", { name: "What a loss would cost" });
    const records = await within(dialog).findByLabelText(/Personal records you keep/);
    await waitFor(() => expect(records).toHaveValue("10000"));
    await userEvent.clear(records);
    await userEvent.type(records, "many");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("enter a number of 0 or more");
    await userEvent.clear(records);
    await userEvent.type(records, "20,000");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.calls.find((c: Call) => c.method === "PUT")?.body).toEqual({ numbers: { currency: "EUR", records: 20000, cost_per_record: 150 } }));
    expect(await screen.findByText("3 findings have a new priority or amount.")).toBeInTheDocument();
  }, 20_000);

  it("says plainly when no numbers were entered", async () => {
    open({ score_parts: parts });
    expect(await screen.findByText(/No amount of money is shown/)).toBeInTheDocument();
    expect(money(12, "XXXX")).toBe("12 XXXX");
    await expectNoAxeViolations();
  });
});

describe("what a key opens", () => {
  it("asks only after the person agrees, then lists what the key opens", async () => {
    const answer: KeyReach["answer"] = {
      provider: "github", kind: "personal token", credential: "ghp_...", live: true, account: "acme", summary: "It can change 2 repositories.", level: "write",
      access: [{ kind: "repository", name: "acme/shop", level: "write", private: true }], total: 2, limits: ["The organisation list was refused."], calls: ["GET https://api.github.com/user"], checked_at: "2026-12-20T09:00:00Z",
    };
    const api = open({ kind: "secrets" }, { "POST findings/f_12/key-reach": { body: { answer, guide } } });
    await userEvent.click(await screen.findByRole("button", { name: "See what this key opens" }));
    expect(api.calls.some((c: Call) => c.method === "POST")).toBe(false);
    const dialog = await screen.findByRole("alertdialog");
    expect(dialog).toHaveTextContent("sends it only to the service that issued it");
    await userEvent.click(within(dialog).getByRole("button", { name: "Ask the service" }));
    expect(await screen.findByText("The key works")).toBeInTheDocument();
    expect(api.calls.find((c: Call) => c.method === "POST")?.body).toEqual({ send_key: true });
    expect(screen.getByText("acme/shop")).toBeInTheDocument();
    expect(screen.getByText("1 more are not listed.")).toBeInTheDocument();
    await expectNoAxeViolations();
  }, 20_000);

  it("is not shown for other findings", async () => {
    open({ kind: "code" });
    await screen.findByText("Same flaw elsewhere");
    expect(screen.queryByText("What this key opens")).not.toBeInTheDocument();
  });
});

describe("search all projects", () => {
  it("asks whether an unconfirmed flaw is real, and links what it finds", async () => {
    const api = open(
      { label: "lead" },
      {
        "POST findings/f_12/hunt": {
          body: {
            rule: { id: "hunt_1", title: "SQL injection" },
            projects: [{ id: "prj_1", name: "shop", files_searched: 4, found: 0, new: 0 }, { id: "prj_2", name: "billing", files_searched: 9, found: 1, new: 1 }, { id: "prj_3", name: "old", files_searched: 0, found: 0, new: 0, problem: "the folder is not there any more" }],
            found: [{ project_id: "prj_2", project: "billing", uid: "f_99", id: "KST-4", file: "src/pay.ts", line: 8, snippet: "db.query(x)", new: true }],
            new: 1,
          },
        },
      },
    );
    await userEvent.click(await screen.findByRole("button", { name: "Search all projects" }));
    await userEvent.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "It is real, search" }));
    expect(await screen.findByRole("link", { name: "billing: KST-4" })).toHaveAttribute("href", expect.stringContaining("/findings/f_99"));
    expect(screen.getByText("2 projects searched, 1 found, 1 new.")).toBeInTheDocument();
    expect(screen.getByText("old was not searched: the folder is not there any more.")).toBeInTheDocument();
    expect(api.calls.find((c: Call) => c.path === "findings/f_12/hunt")?.body).toEqual({ real: true });
  }, 20_000);
});

describe("scan profiles", () => {
  const quick: ScanProfile = {
    name: "quick", description: "Fast checks without AI.", checks: ["secrets", "code"], depth: "quick", source: "built-in",
    plan: { profile: "quick", source: "built-in", depth: "quick", steps: [{ check: "secrets", name: "Leaked keys" }, { check: "code", name: "Code flaws" }], model_review: false, prove: false },
  };
  const routes = (items: ScanProfile[]) =>
    baseRoutes({
      "GET projects": page([projectFixture]),
      [`GET projects/${projectFixture.id}/scan-profiles`]: { body: { items, notes: [] } },
      [`POST projects/${projectFixture.id}/scans/plan`]: { body: planFixture },
      [`POST projects/${projectFixture.id}/scans`]: { body: scanFixture },
      [`PUT projects/${projectFixture.id}/scan-profiles/payments`]: { body: { ...quick, name: "payments", source: "project", file: ".kestiro/profiles/payments.yaml" } },
    });

  it("starts a scan with the chosen profile and sends no checks of its own", async () => {
    const api = fakeApi(routes([quick]));
    renderApp("/scans/new");
    await userEvent.click(await screen.findByRole("combobox", { name: /Profile/ }));
    await userEvent.click(await screen.findByRole("option", { name: /quick/ }));
    expect(await screen.findByText("1. Leaked keys")).toBeInTheDocument();
    expect(screen.queryByRole("checkbox", { name: /Secrets/ })).not.toBeInTheDocument();
    await expectNoAxeViolations();
    await userEvent.click(screen.getByRole("button", { name: "Start the scan" }));
    await waitFor(() => expect(api.calls.find((c: Call) => c.method === "POST" && c.path.endsWith("/scans"))?.body).toEqual({ profile: "quick" }));
  }, 20_000);

  it("saves the chosen checks as a profile file", async () => {
    const api = fakeApi(routes([quick]));
    renderApp("/scans/new");
    await userEvent.click(await screen.findByRole("button", { name: "Save these settings as a profile" }));
    const dialog = await screen.findByRole("dialog", { name: "Save as a profile" });
    const name = within(dialog).getByLabelText("Name");
    await userEvent.type(name, "Bad name!");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save the profile" }));
    expect(await within(dialog).findByText(/small letters, digits and dashes/)).toBeInTheDocument();
    await userEvent.clear(name);
    await userEvent.type(name, "payments");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save the profile" }));
    await waitFor(() => expect(api.calls.find((c: Call) => c.method === "PUT")?.body).toMatchObject({ depth: "standard", checks: expect.arrayContaining(["code", "secrets"]) }));
  }, 20_000);
});
