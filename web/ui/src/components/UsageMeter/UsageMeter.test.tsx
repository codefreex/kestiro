import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { UsageMeter } from "./UsageMeter";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("UsageMeter", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <UsageMeter label="Scans this month" used={1240} limit={2000} unit="scans" hint="Resets on 1 January" />
        <UsageMeter label="Seats" used={9} limit={10} unit="seats" />
        <UsageMeter label="Agents" used={12} unit="agents" />
      </div>
    ));
  });

  it("states used and limit in text and on the meter", () => {
    render(<UsageMeter label="Seats" used={9} limit={10} unit="seats" />);
    expect(screen.getByText("9 of 10 seats (90%)")).toBeInTheDocument();
    const meter = screen.getByRole("meter", { name: "Seats" });
    expect(meter).toHaveAttribute("aria-valuenow", "9");
    expect(meter).toHaveAttribute("aria-valuemax", "10");
    expect(meter.getAttribute("aria-valuetext")).toContain("Close to the limit");
  });
});
