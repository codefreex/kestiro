import { afterEach, describe, expect, it, vi } from "vitest";
import { configure, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderWithProviders } from "../../../test/render";
import { fakeApi } from "../../../test/server";
import { ProofPlayerView } from "./ProofPlayer";
import { RunView } from "./LiveTestsPage";
import type { AttackMap, PentestProof, PentestRun } from "./api";

configure({ asyncUtilTimeout: 5000 });
afterEach(() => vi.unstubAllGlobals());

function run(over: Partial<PentestRun> = {}): PentestRun {
  return {
    run: "20261224-000000-shop",
    target: "https://shop.example.test",
    environment: "staging",
    mode: "grey",
    started_at: "2026-12-24T00:00:00Z",
    finished_at: "2026-12-24T00:02:00Z",
    requests: 42,
    proof: "valid",
    checks: [
      { check: "xss", title: "Cross-site scripting", ran: true },
      { check: "ssrf", title: "Server-side request forgery", ran: false, note: "no callback set" },
    ],
    results: [
      {
        check: "sqli",
        rule_id: "sqli.error",
        title: "SQL injection on /search",
        severity: "high",
        label: "verified",
        url: "https://shop.example.test/search",
        locator: "q",
        cwe: "CWE-89",
        detail: "A database error came back for a crafted value.",
        remediation: "Use parameterised queries.",
        exchange_count: 2,
      },
    ],
    ...over,
  };
}

const attackMap: AttackMap = {
  target: "https://shop.example.test",
  hosts: ["shop.example.test"],
  discovered: 2,
  tested: 1,
  findings: 1,
  endpoints: [
    { method: "GET", path: "/", sources: ["crawl"], tested: true, findings: 0 },
    { method: "GET", path: "/search", params: ["q"], sources: ["link"], auth: "none", tested: true, findings: 1, top_severity: "high" },
  ],
};

const proof: PentestProof = {
  rule_id: "sqli.error",
  title: "SQL injection on /search",
  label: "verified",
  proof: "valid",
  steps: [
    { n: 1, title: "Request that reaches the issue", method: "GET", url: "https://shop.example.test/search?q=1", status: 200, response_excerpt: "ok" },
    { n: 2, title: "Sent the request that shows the issue", method: "GET", url: "https://shop.example.test/search?q=1'", status: 500, response_excerpt: "SQL syntax error near ''" },
  ],
};

describe("ProofPlayerView", () => {
  it("plays the proof step by step and says the signed bundle verifies", async () => {
    const user = userEvent.setup();
    renderWithProviders(<main>{<ProofPlayerView proof={proof} />}</main>);
    expect(screen.getByText("Signed proof checks out")).toBeInTheDocument();
    expect(screen.getByText(/Step 1 of 2/)).toBeInTheDocument();
    expect(screen.getByText(/q=1$/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(screen.getByText(/Step 2 of 2/)).toBeInTheDocument();
    expect(screen.getByText(/SQL syntax error/)).toBeInTheDocument();
    expect(screen.getByText("500")).toBeInTheDocument();
    await expectNoAxeViolations();
  });
});

describe("RunView", () => {
  it("shows findings, opens a playable proof, and lists the attack map", async () => {
    const user = userEvent.setup();
    fakeApi({
      "GET pentest/runs/20261224-000000-shop/attack-map": { body: attackMap },
      "GET pentest/runs/20261224-000000-shop/proof": { body: proof },
    });
    renderWithProviders(<main>{<RunView run="20261224-000000-shop" data={run()} />}</main>);

    expect(screen.getAllByText("https://shop.example.test").length).toBeGreaterThan(0);
    expect(screen.getByText("SQL injection on /search")).toBeInTheDocument();
    expect(screen.getByText("Confirmed")).toBeInTheDocument();

    // Play the proof: the recorded steps load from the signed bundle.
    await user.click(screen.getByRole("button", { name: "Play proof" }));
    await waitFor(() => expect(screen.getByText(/Step 1 of 2/)).toBeInTheDocument());

    // The attack map lists every discovered endpoint with its findings count.
    await user.click(screen.getByRole("tab", { name: /Attack map/ }));
    const table = await screen.findByRole("grid", { name: "Attack map" });
    expect(within(table).getByText("/search")).toBeInTheDocument();
    expect(within(table).getByText("/")).toBeInTheDocument();
  });

  it("re-tests one finding from the console (CMP-028 person-only trigger)", async () => {
    const user = userEvent.setup();
    const srv = fakeApi({
      "GET pentest/runs/20261224-000000-shop/attack-map": { body: attackMap },
      "POST pentest/runs/20261224-000000-shop/retest": { body: { run: "20261224-000100-shop", status: "started" } },
    });
    renderWithProviders(<main>{<RunView run="20261224-000000-shop" data={run()} />}</main>);

    await user.click(screen.getByRole("button", { name: "Re-test" }));
    await waitFor(() => expect(screen.getByText("Re-test started")).toBeInTheDocument());
    const call = srv.calls.find((c) => c.method === "POST" && c.path === "pentest/runs/20261224-000000-shop/retest");
    expect(call).toBeTruthy();
    expect((call!.body as { rule_id: string }).rule_id).toBe("sqli.error");
  });

  it("re-tests the target's changed endpoints from the run header (CMP-028 deploy trigger)", async () => {
    const user = userEvent.setup();
    const srv = fakeApi({
      "GET pentest/runs/20261224-000000-shop/attack-map": { body: attackMap },
      "POST pentest/deploy-hook": { body: { run: "20261224-000200-shop", status: "started" } },
    });
    renderWithProviders(<main>{<RunView run="20261224-000000-shop" data={run()} />}</main>);

    await user.click(screen.getByRole("button", { name: "Re-test changed endpoints" }));
    await waitFor(() => expect(screen.getByText("Re-test started")).toBeInTheDocument());
    const call = srv.calls.find((c) => c.method === "POST" && c.path === "pentest/deploy-hook");
    expect(call).toBeTruthy();
    const body = call!.body as { target: string; changed_endpoints?: string[] };
    expect(body.target).toBe("https://shop.example.test");
    expect(body.changed_endpoints).toEqual(["/search"]);
  });
});
