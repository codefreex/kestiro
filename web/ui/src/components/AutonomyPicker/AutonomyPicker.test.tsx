import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { AutonomyPicker } from "./AutonomyPicker";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("AutonomyPicker", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => <AutonomyPicker maxMode="ask" environment="production" defaultValue="ask" />);
  });

  it("shows all five levels in customer words, never level codes", () => {
    const { container } = render(<AutonomyPicker maxMode="ask" environment="production" />);
    const text = container.textContent ?? "";
    for (const word of ["Watch only", "Suggest", "Ask first", "Act and tell me", "Fully automatic"]) {
      expect(text).toContain(word);
    }
    expect(text).not.toMatch(/\bL[0-4]\b/);
    expect(text).not.toMatch(/autonomy level|ceiling/i);
  });

  it("locks levels above the limit but keeps them focusable, and explains why", async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();
    render(<AutonomyPicker maxMode="ask" onValueChange={onChange} lockedReason="Production allows up to Ask first." />);
    for (const name of ["Act and tell me", "Fully automatic"]) {
      const locked = screen.getByRole("radio", { name: new RegExp(name) });
      expect(locked).toHaveAttribute("aria-disabled", "true");
      expect(locked).toHaveAccessibleDescription("Production allows up to Ask first.");
      await user.click(locked);
    }
    expect(onChange).not.toHaveBeenCalled();
    await user.click(screen.getByRole("radio", { name: "Suggest" }));
    expect(onChange).toHaveBeenCalledWith("suggest");
    expect(screen.getByText(/proposes fixes/)).toBeInTheDocument();
  });

  it("moves with arrow keys", async () => {
    const user = userEvent.setup();
    render(<AutonomyPicker defaultValue="ask" />);
    screen.getByRole("radio", { name: "Ask first" }).focus();
    await user.keyboard("{ArrowRight}");
    expect(screen.getByRole("radio", { name: "Act and tell me" })).toHaveAttribute("aria-checked", "true");
  });
});
