import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Stepper } from "./Stepper";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

const steps = [
  { id: "ws", label: "Name your workspace" },
  { id: "repo", label: "Connect a repository", description: "GitHub or GitLab" },
  { id: "scan", label: "Run the first scan" },
  { id: "invite", label: "Invite your team" },
];

describe("Stepper", () => {
  it("is accessible in both themes, both orientations", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <Stepper steps={steps} current={1} />
        <Stepper aria-label="Setup progress" steps={steps} current={2} orientation="vertical" onStepClick={() => {}} />
      </div>
    ));
  });

  it("marks the current step and lets people go back", async () => {
    const user = userEvent.setup();
    const onStepClick = vi.fn();
    render(<Stepper steps={steps} current={2} onStepClick={onStepClick} />);
    expect(screen.getByText("Run the first scan").closest("li")).toHaveAttribute("aria-current", "step");
    await user.click(screen.getByRole("button", { name: /Name your workspace/ }));
    expect(onStepClick).toHaveBeenCalledWith(0);
  });
});
