import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { KillSwitch } from "./KillSwitch/KillSwitch";
import { AutonomyPicker, autonomyModes } from "./AutonomyPicker/AutonomyPicker";
import { FilterBar } from "./FilterBar/FilterBar";
import { OfflineBanner } from "./OfflineBanner/OfflineBanner";
import { proofDescriptions } from "./ProofLabel/ProofLabel";

// Regressions from the wording review: default texts that promised something untrue, or used
// words the product reserves elsewhere.
describe("shared wording", () => {
  it("the resume dialog does not promise that stopped actions continue", async () => {
    const user = userEvent.setup();
    render(<KillSwitch onStop={() => ({ stopped: 1, ms: 100 })} state="stopped" result={{ stopped: 1, ms: 100 }} onResume={() => {}} />);
    await user.click(screen.getByRole("button", { name: "Resume" }));
    expect(await screen.findByText(/Actions canceled by the stop are not repeated\./)).toBeInTheDocument();
    expect(screen.queryByText(/pick up from where/)).toBeNull();
  });

  it("the automation picker says Maximum allowed and no level promises everything can be undone", () => {
    render(<AutonomyPicker maxMode="ask" environment="production" />);
    expect(screen.getByText("Maximum allowed here: Ask first.")).toBeInTheDocument();
    for (const m of autonomyModes) {
      expect(m.description).not.toMatch(/Undo stays available|can undo by itself|Everything is logged and can be undone/);
    }
    expect(autonomyModes.find((m) => m.value === "auto")?.description).toContain("sent payments and messages cannot");
  });

  it("the filter bar's default placeholder uses the customer proof word", () => {
    render(<FilterBar filters={[]} onFiltersChange={() => {}} />);
    expect(screen.getByPlaceholderText("Filter: severity:critical proof:confirmed status:open")).toBeInTheDocument();
  });

  it("the offline banner does not claim changes are queued", () => {
    render(<OfflineBanner offline />);
    expect(screen.getByText(/Changes are not sent while you are offline/)).toBeInTheDocument();
    expect(screen.queryByText(/send by themselves/)).toBeNull();
  });

  it("proof descriptions are the one shared set", () => {
    expect(proofDescriptions).toEqual({
      verified: "Kestiro reproduced it and attached a signed evidence file.",
      likely: "Two independent checks agree; not reproduced yet.",
      lead: "One signal only; worth a look, not reproduced yet.",
    });
  });
});
