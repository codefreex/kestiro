import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { autonomyModes, proofDescriptions } from "@kestiro/ui";
import { automationLevels } from "../src/lib/automation";
import { findingStatusWords, proofWords } from "../src/lib/words";
import { routeById } from "../src/app/routeMeta";
import { NoPermissionState } from "../src/components/States";

// Regressions from the wording review.
describe("console wording", () => {
  it("automation levels use the shared words and do not claim everything can be undone", () => {
    expect(automationLevels.map((l) => l.description)).toEqual(autonomyModes.map((m) => m.description));
    expect(automationLevels[4]!.description).toContain("most changes can be undone (sent payments and messages cannot)");
    expect(automationLevels.map((l) => l.description).join(" ")).not.toMatch(/logged and can be undone|Undo stays available/);
  });

  it("proof descriptions come from the shared set", () => {
    expect(proofWords.verified.description).toBe(proofDescriptions.verified);
    expect(proofWords.lead.description).not.toMatch(/not yet a finding|not yet confirmed/);
  });

  it("finding statuses read the same as in Cloud", () => {
    expect(findingStatusWords.fixing).toBe("Being fixed");
    expect(findingStatusWords.accepted).toBe("Risk accepted");
  });

  it("the Reports page does not promise evidence packs", () => {
    expect(routeById("reports").description).toBe("Reports of your findings to download and share.");
  });

  it("the no-access state does not send people to organization owners", () => {
    render(<NoPermissionState />);
    expect(screen.getByText(/owner of this Kestiro install/)).toBeInTheDocument();
    expect(screen.queryByText(/organization/)).toBeNull();
  });
});
