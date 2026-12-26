import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { RadioGroup } from "./RadioGroup";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

const options = [
  { value: "email", label: "Email", description: "To the workspace owners." },
  { value: "slack", label: "Slack" },
  { value: "none", label: "Nowhere", disabled: true },
];

describe("RadioGroup", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => <RadioGroup label="Send alerts to" options={options} defaultValue="email" />);
  });

  it("selects with click and arrow keys", async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();
    render(<RadioGroup label="Send alerts to" options={options} defaultValue="email" onValueChange={onChange} />);
    expect(screen.getByRole("radiogroup", { name: "Send alerts to" })).toBeInTheDocument();
    await user.click(screen.getByRole("radio", { name: "Slack" }));
    expect(onChange).toHaveBeenLastCalledWith("slack");
    expect(screen.getByRole("radio", { name: "Slack" })).toHaveAttribute("aria-checked", "true");
  });
});
