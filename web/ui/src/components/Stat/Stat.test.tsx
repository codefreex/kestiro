import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { Stat } from "./Stat";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("Stat", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <Stat label="Verified critical findings" value="3" delta={{ value: "−2", direction: "down", good: true, period: "since last week" }} />
        <Stat label="Agents live" value="7" hint="2 in Enforce" sample />
      </div>
    ));
  });

  it("labels sample data", () => {
    render(<Stat label="Agents live" value="7" sample />);
    expect(screen.getByText("Sample data")).toBeInTheDocument();
  });
});
