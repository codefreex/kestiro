import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Checkbox } from "./Checkbox";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("Checkbox", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <Checkbox label="Email me about approvals" description="At most one email an hour." defaultChecked />
        <Checkbox aria-label="Select row" />
        <Checkbox label="Some selected" indeterminate />
        <Checkbox label="Locked" disabled />
      </div>
    ));
  });

  it("toggles by clicking the label", async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();
    render(<Checkbox label="Email me about approvals" onCheckedChange={onChange} />);
    const box = screen.getByRole("checkbox", { name: "Email me about approvals" });
    await user.click(screen.getByText("Email me about approvals"));
    expect(onChange).toHaveBeenLastCalledWith(true);
    expect(box).toHaveAttribute("aria-checked", "true");
  });
});
