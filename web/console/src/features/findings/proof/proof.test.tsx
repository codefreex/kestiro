import { describe, expect, it } from "vitest";
import { configure, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderWithProviders } from "../../../../test/render";
import { fakeApi } from "../../../../test/server";
import { ProofTimeline, ProofTimelineView } from "./ProofTimeline";
import { Variants } from "./Variants";
import { shownLabel, stages, type ProofTimelineData } from "./api";

configure({ asyncUtilTimeout: 5000 });

const T0 = "2026-12-23T10:00:00Z";
const at = (s: number) => new Date(Date.parse(T0) + s * 1000).toISOString();
const bundle = "/home/pat/.kestiro/evidence/prj_1/KST-4-fuzz-20261223T100010Z-ab12cd";

function timeline(over: Partial<ProofTimelineData> = {}): ProofTimelineData {
  return {
    finding_uid: "fnd_1",
    current_label: "verified",
    steps: [
      { kind: "detected", at: at(0), label: "lead", summary: "Found by kestiro fuzz (go).", actor: { kind: "kestiro", name: "Kestiro" } },
      { kind: "reproduced", at: at(10), label: "verified", summary: "Reproduced in an isolated run, away from your system from a crash input found by fuzzing.", evidence_bundle: bundle },
      { kind: "replayed", at: at(10), label: "verified", summary: "Replayed 3 of 3 times in fresh isolated runs, crashing in the same place.", evidence_bundle: bundle },
      { kind: "signed", at: at(11), label: "verified", summary: "Signed proof checked against your trusted keys (key 0a1b2c3d4e5f).", evidence_bundle: bundle, signature_valid: true },
      { kind: "patch_applied", at: at(60), label: "verified", summary: "Patch applied on branch kestiro/fix-KST-4 (commit 0123456789ab)." },
      { kind: "tests_passed", at: at(61), label: "verified", summary: "Tests passed in an isolated run: go test ./...." },
      { kind: "validated", at: at(62), label: "verified", summary: "The regression test that failed before the patch now passes.", signature_valid: true },
    ],
    ...over,
  };
}

describe("ProofTimeline", () => {
  it("shows the four stages and every step with its evidence", async () => {
    renderWithProviders(<ProofTimelineView timeline={timeline()} />);
    expect(screen.getByRole("heading", { name: "Proof so far" })).toBeInTheDocument();
    expect(screen.getByText("Confirmed")).toBeInTheDocument();
    expect(screen.queryByText(/Nothing is proven yet/)).not.toBeInTheDocument();
    const st = screen.getByRole("list", { name: "Proof and fix stages" });
    for (const s of ["1. Reproduced", "2. Patch applied", "3. Tests pass", "4. Validated"]) {
      expect(within(st).getByText(s)).toBeInTheDocument();
    }
    expect(within(st).getAllByText("Done")).toHaveLength(4);
    const steps = screen.getByRole("list", { name: "Steps, oldest first" });
    expect(within(steps).getAllByRole("listitem")).toHaveLength(7);
    expect(within(steps).getByText("Replayed 3 of 3 times in fresh isolated runs, crashing in the same place.")).toBeInTheDocument();
    expect(within(steps).getAllByText("Signature checks out")).toHaveLength(2);
    expect(screen.getAllByRole("button", { name: "Copy the evidence folder path" }).length).toBeGreaterThan(0);
    await expectNoAxeViolations();
  });

  it("never shows Confirmed without a reproduced step whose signature checks out", () => {
    const broken = timeline({
      steps: timeline().steps.map((s) => (s.kind === "signed" ? { ...s, signature_valid: false } : s)),
    });
    expect(shownLabel(broken)).toBe("likely");
    expect(stages(broken).reproduced).toBe(false);
    renderWithProviders(<ProofTimelineView timeline={broken} />);
    expect(screen.queryByText("Confirmed")).not.toBeInTheDocument();
    expect(screen.getByText("Likely")).toBeInTheDocument();
    expect(screen.getByText("Signature does not check out")).toBeInTheDocument();
    expect(screen.getByText(/does not check out any more/)).toBeInTheDocument();

    const noReproduce = timeline({ steps: timeline().steps.filter((s) => s.kind !== "reproduced") });
    expect(shownLabel(noReproduce)).toBe("likely");
  });

  it("shows a crash that did not replay as unconfirmed", () => {
    const t: ProofTimelineData = {
      finding_uid: "fnd_2",
      current_label: "lead",
      steps: [
        { kind: "detected", at: at(0), label: "lead", summary: "Found by kestiro fuzz (go)." },
        { kind: "not_reproduced", at: at(5), label: "lead", summary: "kestiro fuzz: the crash replayed 1 of 3 times in isolation, so it is not reproduced" },
      ],
    };
    renderWithProviders(<ProofTimelineView timeline={t} />);
    expect(screen.getByText("Unconfirmed")).toBeInTheDocument();
    expect(screen.getByText("Not reproduced")).toBeInTheDocument();
    expect(within(screen.getByRole("list", { name: "Proof and fix stages" })).getAllByText("Not yet")).toHaveLength(4);
    expect(screen.getByText(/Nothing is proven yet/)).toBeInTheDocument();
  });

  it("lays the stages out by the width of the section, not the window", () => {
    renderWithProviders(<ProofTimelineView timeline={timeline()} />);
    const section = screen.getByRole("region", { name: "Proof so far" });
    expect(section.className).toMatch(/(^|\s)@container(\s|$)/);
    const st = screen.getByRole("list", { name: "Proof and fix stages" });
    expect(st.className).toContain("grid-cols-1");
    expect(st.className).not.toMatch(/(^|\s)(sm|md|lg):grid-cols/);
  });

  it("loads from the API, with an empty state and an error state", async () => {
    fakeApi({
      "GET findings/KST-4/proof-timeline": timeline(),
      "GET findings/KST-9/proof-timeline": { finding_uid: "fnd_9", current_label: "lead", steps: [] },
      "GET findings/KST-0/proof-timeline": { status: 404, body: { title: "Not found", status: 404, code: "not_found", detail: "There is no such finding." } },
    });
    const { unmount } = renderWithProviders(<ProofTimeline findingId="KST-4" />);
    expect(await screen.findByText("4. Validated")).toBeInTheDocument();
    unmount();
    const second = renderWithProviders(<ProofTimeline findingId="KST-9" onVerify={() => {}} />);
    expect(await screen.findByText(/Nothing is proven yet/)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Proof so far" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Verify" })).toBeInTheDocument();
    second.unmount();
    renderWithProviders(<ProofTimeline findingId="KST-0" />);
    expect(await screen.findByText("Could not load the proof steps")).toBeInTheDocument();
  });

  it("renders in the light theme without accessibility problems", async () => {
    renderWithProviders(<ProofTimelineView timeline={timeline()} compact />, { theme: "light" });
    expect(screen.queryByRole("list", { name: "Steps, oldest first" })).not.toBeInTheDocument();
    await expectNoAxeViolations();
  });
});

describe("Variants", () => {
  it("lists variants and looks for more from a confirmed finding", async () => {
    const api = fakeApi({
      "GET findings/KST-4/variants": {
        items: [
          {
            uid: "fnd_7", id: "KST-7", seq: 7, project_id: "prj_1", kind: "code", rule_id: "go-sql-concat", title: "Possible variant of KST-4: SQL built from input",
            severity: "medium", label: "lead", status: "open", confidence: 0.3, context_score: 4, location: { file: "app/orders.go", start_line: 4 },
            first_seen: T0, last_seen: T0, updated_at: T0,
          },
        ],
        next_cursor: null,
      },
      "POST findings/KST-4/variants/hunt": { status: 202, body: { finding_uid: "fnd_4", status: "done", found: 1, started_at: T0 } },
    });
    renderWithProviders(<Variants findingId="KST-4" confirmed />);
    expect(await screen.findByText("app/orders.go:4")).toBeInTheDocument();
    expect(screen.getByText("Unconfirmed")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Look for variants" }));
    expect(api.calls.some((c) => c.method === "POST" && c.path === "findings/KST-4/variants/hunt")).toBe(true);
    await expectNoAxeViolations();
  });

  it("asks to verify first when the finding is not confirmed", async () => {
    fakeApi({ "GET findings/KST-5/variants": { items: [], next_cursor: null } });
    renderWithProviders(<Variants findingId="KST-5" confirmed={false} />);
    expect(screen.getByRole("button", { name: "Look for variants" })).toHaveAttribute("aria-disabled", "true");
    expect(screen.getByText(/Verify this one first/)).toBeInTheDocument();
    expect(await screen.findByText("No variants are recorded.")).toBeInTheDocument();
  });
});
