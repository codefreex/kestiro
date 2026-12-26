import { beforeAll, describe, expect, it } from "vitest";
import { configure, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { parseFilterQuery } from "@kestiro/ui";
import { expectNoAxeViolations, renderApp, warmPages } from "../../../../test/render";
import { fakeApi, type Call } from "../../../../test/server";
import { page } from "../../../../test/fixtures";
import { baseRoutes, findingDetail, findingSummary, viewsFixture } from "../../../../test/find-fixtures";
import type { FindingDetail, FindingOccurrence, FindingPage } from "../../../api/types";
import { filtersToParams } from "../query";
import { findingCommands } from "./commands";
import { eventText } from "./sections";
import { assigneeProblem, impactAuthor } from "./triageFields";

configure({ asyncUtilTimeout: 5000 });
beforeAll(() => warmPages("findings"), 60_000);

const occ = (n: number, over: Partial<FindingOccurrence> = {}): FindingOccurrence => ({
  uid: `f_${n}`,
  id: `KST-${n}`,
  title: `SQL injection in orders query ${n}`,
  severity: "high",
  label: "lead",
  status: "open",
  location: { file: `src/api/admin${n}.ts`, start_line: 7 },
  ...over,
});

function routes(detail: Partial<FindingDetail> = {}, over: Record<string, unknown> = {}) {
  const rows = [findingSummary(12, { severity: "critical", label: "verified", assignee: "Ana Ruiz" }), findingSummary(13, { severity: "high", label: "lead" })];
  return baseRoutes({
    "GET findings": { ...page(rows), total: 2 } satisfies FindingPage,
    "GET findings/views": { items: viewsFixture },
    "GET findings/f_12": { body: findingDetail(detail) },
    ...over,
  });
}

describe("terminal commands for a finding", () => {
  it("offers the real CLI command for each state, then how to show it", () => {
    const cmd = (status: FindingDetail["status"], label: FindingDetail["label"]) => findingCommands({ id: "KST-12", status, label }).map((c) => c.command);
    expect(cmd("open", "lead")).toEqual(["kestiro verify KST-12", "kestiro findings show KST-12"]);
    expect(cmd("open", "likely")).toEqual(["kestiro verify KST-12", "kestiro findings show KST-12"]);
    expect(cmd("open", "verified")).toEqual(["kestiro fix KST-12", "kestiro findings show KST-12"]);
    expect(cmd("fixing", "verified")).toEqual(["kestiro verify KST-12", "kestiro findings show KST-12"]);
    for (const s of ["fixed", "accepted", "not_reproduced"] as const) {
      expect(cmd(s, "verified")).toEqual(["kestiro findings update KST-12 --status open", "kestiro findings show KST-12"]);
    }
  });

  it("never puts anything but a KST id into a command", () => {
    expect(findingCommands({ id: "KST-1; rm -rf /", status: "open", label: "lead" })).toEqual([]);
    expect(findingCommands({ id: "fnd_abc", status: "open", label: "lead" })).toEqual([]);
  });
});

describe("history words", () => {
  it("says who a finding was given to, and when the business impact changed", () => {
    const e = { id: 1, at: "2026-12-20T10:00:00Z", actor: "pat" };
    expect(eventText({ ...e, kind: "assignee", to: "Ana Ruiz" })).toBe("Assigned to Ana Ruiz");
    expect(eventText({ ...e, kind: "assignee", from: "Ana Ruiz", to: "Sam" })).toBe("Assigned to Sam (was Ana Ruiz)");
    expect(eventText({ ...e, kind: "assignee", from: "Sam" })).toBe("Given to nobody (was Sam)");
    expect(eventText({ ...e, kind: "impact", to: "edited" })).toBe("Business impact edited");
    expect(eventText({ ...e, kind: "impact", to: "cleared" })).toBe("Business impact cleared");
  });

  it("names who wrote the business impact: the tool that found it, or a person", () => {
    expect(impactAuthor({ business_impact_by: "semgrep", source: "semgrep" })).toMatch(/^Suggested by semgrep/);
    expect(impactAuthor({ business_impact_by: "kestiro", source: "kestiro" })).toMatch(/^Suggested by Kestiro scan/);
    expect(impactAuthor({ business_impact_by: "pat", source: "kestiro" })).toBe("Written by pat.");
    expect(impactAuthor({ source: "kestiro" })).toBeUndefined();
  });

  it("checks a typed name before sending it", () => {
    expect(assigneeProblem("Ana Ruiz")).toBeUndefined();
    expect(assigneeProblem("two\nlines")).toBe("Use one line.");
    expect(assigneeProblem("a".repeat(201))).toMatch(/at most 200/);
  });
});

describe("assignee filter", () => {
  it("maps assignee:me, assignee:none and a quoted name to the API", () => {
    expect(filtersToParams(parseFilterQuery("assignee:me")).params).toEqual({ assignee: "me" });
    expect(filtersToParams(parseFilterQuery("assignee:none status:open")).params).toEqual({ assignee: "none", status: ["open"] });
    expect(filtersToParams(parseFilterQuery('assignee:"Ana Ruiz"')).params).toEqual({ assignee: "Ana Ruiz" });
  });

  it("explains what it cannot do", () => {
    expect(filtersToParams(parseFilterQuery("-assignee:me")).problems[0]).toMatch(/Excluding a person is not supported/);
    const two = filtersToParams(parseFilterQuery("assignee:ana assignee:sam"));
    expect(two.params.assignee).toBe("ana");
    expect(two.problems[0]).toMatch(/one person at a time/);
  });

  it("sends the filter from the address, and shows who each row is assigned to", async () => {
    const api = fakeApi(routes());
    renderApp("/findings?q=assignee%3Ame");
    const list = await screen.findByRole("list", { name: "Findings" });
    await waitFor(() => expect(api.calls.some((c) => c.path === "findings" && c.query.get("assignee") === "me")).toBe(true));
    expect(within(list).getByTitle("Assigned to Ana Ruiz")).toHaveTextContent("Ana Ruiz");
  });
});

describe("findings list words", () => {
  it("shows severity as its shape and its word on every row, not the shape alone", async () => {
    fakeApi(routes());
    renderApp("/findings");
    const list = await screen.findByRole("list", { name: "Findings" });
    for (const [id, word] of [
      ["f_12", "Critical"],
      ["f_13", "High"],
    ] as const) {
      const row = list.querySelector(`[data-row-uid="${id}"]`) as HTMLElement;
      const sev = row.querySelector("[data-severity]") as HTMLElement;
      expect(sev.querySelector("[data-shape]")).not.toBeNull();
      const w = within(sev).getByText(word);
      expect(w.className).not.toMatch(/sr-only/);
    }
  });

  it("uses the same action words in the bulk bar as in the detail", async () => {
    fakeApi(routes());
    renderApp("/findings");
    await screen.findByRole("list", { name: "Findings" });
    fireEvent.click(screen.getByRole("checkbox", { name: "Select KST-13" }));
    const bar = screen.getByRole("region", { name: "Bulk actions" });
    expect(within(bar).getByRole("button", { name: "Accept risk…" })).toBeInTheDocument();
    expect(within(bar).getByRole("button", { name: "Mark as not reproduced…" })).toBeInTheDocument();
  });
});

/** Block headings of the detail, in order. */
function blockTitles(root: HTMLElement, level: 2 | 3): string[] {
  return within(root)
    .getAllByRole("heading", { level })
    .map((h) => h.textContent ?? "");
}

const sharedBlocks = ["Summary", "Business impact", "Location", "Proof", "Evidence", "Signature check", "Same flaw elsewhere", "Fixes", "Review", "In the terminal", "History"];

describe("one detail for the pane and the page", () => {
  it("shows the same blocks in both layouts", async () => {
    fakeApi(routes());
    const r = renderApp("/findings/f_12");
    await screen.findByRole("heading", { level: 1, name: "SQL injection in /orders" });
    const pageTitles = blockTitles(screen.getByRole("main"), 2);
    for (const t of sharedBlocks) expect(pageTitles).toContain(t);
    r.unmount();

    fakeApi(routes());
    renderApp("/findings?open=f_12");
    const pane = await screen.findByTestId("finding-pane");
    await within(pane).findByRole("heading", { level: 2, name: "SQL injection in /orders" });
    const paneTitles = blockTitles(pane, 3);
    for (const t of sharedBlocks) expect(paneTitles).toContain(t);
    // The same action words in both.
    expect(within(pane).getByRole("button", { name: "Accept risk…" })).toBeInTheDocument();
    expect(within(pane).getByRole("button", { name: "Mark as not reproduced…" })).toBeInTheDocument();
  });

  it("assigns a finding to me from the page, and shows the person", async () => {
    let assigned: string | undefined;
    const api = fakeApi(
      routes(
        {},
        {
          "GET findings/f_12": () => ({ body: findingDetail({ assignee: assigned }) }),
          "PATCH findings/f_12": (c: Call) => {
            assigned = (c.body as { assignee: string }).assignee === "me" ? "pat" : (c.body as { assignee: string }).assignee || undefined;
            return { body: findingDetail({ assignee: assigned }) };
          },
        },
      ),
    );
    renderApp("/findings/f_12");
    const user = userEvent.setup();
    await screen.findByRole("heading", { level: 1, name: "SQL injection in /orders" });
    expect(screen.getByTestId("finding-assignee")).toHaveTextContent("Nobody");
    await user.click(screen.getByRole("button", { name: "Assign KST-12" }));
    await user.click(screen.getByRole("button", { name: "Assign to me" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "PATCH")).toBe(true));
    expect(api.calls.find((c) => c.method === "PATCH")!.body).toEqual({ assignee: "me" });
    expect(await screen.findByTestId("finding-assignee")).toHaveTextContent("pat");
    expect(await screen.findByText("Assigned KST-12 to pat")).toBeInTheDocument();

    // A typed name, then nobody.
    await user.click(screen.getByRole("button", { name: "Change who KST-12 is assigned to" }));
    const box = screen.getByRole("textbox", { name: "Name or email" });
    await user.clear(box);
    await user.type(box, "Ana Ruiz{Enter}");
    await waitFor(() => expect(api.calls.filter((c) => c.method === "PATCH").at(-1)!.body).toEqual({ assignee: "Ana Ruiz" }));
    expect(await screen.findByTestId("finding-assignee")).toHaveTextContent("Ana Ruiz");
    await user.click(screen.getByRole("button", { name: "Change who KST-12 is assigned to" }));
    await user.click(screen.getByRole("button", { name: "Unassign" }));
    await waitFor(() => expect(api.calls.filter((c) => c.method === "PATCH").at(-1)!.body).toEqual({ assignee: "" }));
    expect(await screen.findByTestId("finding-assignee")).toHaveTextContent("Nobody");
  });

  it("starts the business impact from the tool's note, saves the edit and keeps the status", async () => {
    let note: Partial<FindingDetail> = { business_impact: "Order history of every customer could be read.", business_impact_by: "semgrep", source: "semgrep" };
    const api = fakeApi(
      routes(
        {},
        {
          "GET findings/f_12": () => ({ body: findingDetail(note) }),
          "PATCH findings/f_12": (c: Call) => {
            note = { business_impact: (c.body as { business_impact: string }).business_impact, business_impact_by: "pat", source: "semgrep" };
            return { body: findingDetail(note) };
          },
        },
      ),
    );
    renderApp("/findings?open=f_12");
    const pane = await screen.findByTestId("finding-pane");
    expect(await within(pane).findByTestId("business-impact")).toHaveTextContent("Order history of every customer could be read.");
    expect(within(pane).getByText(/^Suggested by semgrep/)).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(within(pane).getByRole("button", { name: "Edit business impact" }));
    const area = within(pane).getByRole("textbox", { name: "What would it cost if someone used this flaw?" }) as HTMLTextAreaElement;
    expect(area.value).toBe("Order history of every customer could be read.");
    await user.type(area, " Fines under GDPR.");
    await user.click(within(pane).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "PATCH")).toBe(true));
    expect(api.calls.find((c) => c.method === "PATCH")!.body).toEqual({ business_impact: "Order history of every customer could be read. Fines under GDPR." });
    expect(await within(pane).findByTestId("business-impact")).toHaveTextContent("Fines under GDPR.");
    expect(within(pane).getByText("Written by pat.", { exact: false })).toBeInTheDocument();
  });

  it("lists where else the same flaw is, with the true count, and opens one in the pane", async () => {
    fakeApi(
      routes(
        { occurrences: [occ(20), occ(21, { severity: "medium", status: "fixed", label: "verified" })], occurrences_total: 3 },
        { "GET findings/f_20": { body: findingDetail({ uid: "f_20", id: "KST-20", title: "SQL injection in admin" }) } },
      ),
    );
    renderApp("/findings?open=f_12");
    const pane = await screen.findByTestId("finding-pane");
    expect(await within(pane).findByText("3 other places in this project. Showing the first 2.")).toBeInTheDocument();
    const places = within(pane).getByRole("list", { name: "Other places with the same flaw as KST-12" });
    expect(within(places).getAllByRole("listitem")).toHaveLength(2);
    expect(within(places).getByText("src/api/admin21.ts:7")).toBeInTheDocument();
    expect(within(places).getByText("Medium")).toBeInTheDocument();
    fireEvent.click(within(places).getByRole("button", { name: "KST-20, High, at src/api/admin20.ts:7" }));
    expect(await within(screen.getByTestId("finding-pane")).findByRole("heading", { level: 2, name: "SQL injection in admin" })).toBeInTheDocument();
  });

  it("says plainly when the flaw is nowhere else, and links occurrences to their page on the full page", async () => {
    fakeApi(routes());
    const r = renderApp("/findings/f_12");
    expect(await screen.findByText("No other place in this project has this flaw.")).toBeInTheDocument();
    r.unmount();
    fakeApi(routes({ occurrences: [occ(20)], occurrences_total: 1 }));
    renderApp("/findings/f_12");
    expect(await screen.findByText("1 other place in this project.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "KST-20, High, at src/api/admin20.ts:7" })).toHaveAttribute("href", "/findings/f_20");
  });

  it("shows the test of a signed proof and what it printed, and never says there is no evidence", async () => {
    const proof = (steps?: NonNullable<FindingDetail["proof"]>["steps"]): FindingDetail["proof"] => ({ id: "k", kind: "test", result: "reproduced", ran_at: "2026-12-20T10:00:00Z", steps });
    fakeApi(
      routes({
        label: "verified",
        proof: proof([
          { title: "Ran the test greet_test.go, which shows the flaw", request: "func TestGreet(t *testing.T) {}", output: "--- FAIL: TestGreet" },
          { title: "Ran it again with the program ending at line 5 of greet.go", output: "exit status 97" },
        ]),
      }),
    );
    const r = renderApp("/findings/f_12");
    await userEvent.setup().click(await screen.findByRole("button", { name: /^The test/ }));
    expect(screen.getByText("func TestGreet(t *testing.T) {}")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^What it printed/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^What run 2 printed/ })).toBeInTheDocument();
    expect(screen.getByText("Ran it again with the program ending at line 5 of greet.go")).toBeInTheDocument();
    expect(screen.queryByText(/No evidence yet/)).not.toBeInTheDocument();
    r.unmount();
    fakeApi(routes({ label: "verified", proof: proof() }));
    renderApp("/findings/f_12");
    expect(await screen.findByText("The test and what it printed are in the signed evidence file.")).toBeInTheDocument();
    expect(screen.queryByText(/No evidence yet/)).not.toBeInTheDocument();
  });

  it("shows the command for the finding's state, ready to copy", async () => {
    fakeApi(routes({ label: "lead", proof: null }));
    renderApp("/findings/f_12");
    await screen.findByRole("heading", { level: 1, name: "SQL injection in /orders" });
    const cmds = screen.getByRole("list", { name: "Terminal commands" });
    expect(within(cmds).getByText("kestiro verify KST-12")).toBeInTheDocument();
    expect(within(cmds).getByText("kestiro findings show KST-12")).toBeInTheDocument();
    expect(within(cmds).getByRole("button", { name: "Copy the command to reproduce it" })).toBeInTheDocument();
  });

  for (const theme of ["dark", "light"] as const) {
    it(`has no accessibility violations with the new blocks filled in (${theme})`, async () => {
      fakeApi(routes({ assignee: "Ana Ruiz", business_impact: "Card numbers could leak.", business_impact_by: "pat", occurrences: [occ(20)], occurrences_total: 1 }));
      renderApp("/findings/f_12", theme);
      await screen.findByRole("heading", { level: 1, name: "SQL injection in /orders" });
      await screen.findByText("1 other place in this project.");
      await expectNoAxeViolations();
    });
  }
});
