import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Switch } from "./Switch";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("Switch", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <Switch label="Sounds" description="Off by default." />
        <Switch aria-label="Monitor mode" defaultChecked />
      </div>
    ));
  });

  it("toggles and shows the state in text, not color alone", async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();
    render(<Switch label="Sounds" onCheckedChange={onChange} />);
    const sw = screen.getByRole("switch", { name: "Sounds" });
    expect(screen.getByText("Off")).toBeInTheDocument();
    await user.click(sw);
    expect(onChange).toHaveBeenCalledWith(true);
    expect(screen.getByText("On")).toBeInTheDocument();
  });
});
