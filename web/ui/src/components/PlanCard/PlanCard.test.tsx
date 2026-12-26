import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import * as React from "react";
import { BillingPeriodToggle, PlanCard, type BillingPeriod } from "./PlanCard";
import { Button } from "../Button/Button";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

const features = [{ label: "Unlimited scans" }, { label: "Guard for 5 agents", note: "monitor and enforce" }, { label: "SSO", included: false }];

function Pricing({ onChange = () => {} }: { onChange?: (p: BillingPeriod) => void }) {
  const [period, setPeriod] = React.useState<BillingPeriod>("monthly");
  return (
    <div>
      <BillingPeriodToggle
        value={period}
        onValueChange={(p) => {
          setPeriod(p);
          onChange(p);
        }}
        yearlyNote="2 months free"
      />
      <PlanCard name="Team" tagline="For teams shipping every day" price={{ monthly: "$49", yearly: "$490" }} period={period} features={features} cta={<Button variant="primary">Choose Team</Button>} highlight="Most teams pick this" />
      <PlanCard name="Free" price={{ monthly: "$0", yearly: "$0" }} period={period} features={features} current />
    </div>
  );
}

describe("PlanCard", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => <Pricing />);
  });

  it("switches the price with the period toggle and shows the current plan", async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();
    render(<Pricing onChange={onChange} />);
    expect(screen.getByText("$49")).toBeInTheDocument();
    await user.click(screen.getByRole("radio", { name: /Yearly/ }));
    expect(onChange).toHaveBeenCalledWith("yearly");
    expect(screen.getByText("$490")).toBeInTheDocument();
    expect(screen.getAllByText("Current plan").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Not included:", { exact: false }).length).toBeGreaterThan(0);
  });

  // Cloud C04: "From" sat in the price line and tabular figures spaced the price unevenly.
  it("puts a leading From on its own line and does not use tabular figures for the price", () => {
    render(<PlanCard name="Enterprise" price={{ monthly: "From $40,000", yearly: "From $40,000" }} priceSuffix={{ monthly: "per year", yearly: "per year" }} period="yearly" features={features} />);
    const from = screen.getByText("From", { selector: "p" });
    const amount = screen.getByText("$40,000");
    expect(amount).not.toHaveClass("tabular-nums");
    // Seen: "From" on a line of its own above the figure.
    expect(from).toHaveAttribute("data-slot", "price-from");
    expect(amount.closest("p")).not.toBe(from);
    expect(from.compareDocumentPosition(amount) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    // Heard: one phrase, not "From" and "$40,000" apart.
    expect(screen.getByText("From $40,000")).toHaveClass("sr-only");
    expect(from).toHaveAttribute("aria-hidden", "true");
    expect(amount).toHaveAttribute("aria-hidden", "true");
  });

  it("a plain price has no From line", () => {
    render(<PlanCard name="Team" price={{ monthly: "$39" }} period="monthly" features={features} />);
    expect(screen.getByText("$39")).not.toHaveClass("tabular-nums");
    expect(screen.queryByText("From")).not.toBeInTheDocument();
  });
});
