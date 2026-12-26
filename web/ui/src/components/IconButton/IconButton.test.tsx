import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Settings } from "lucide-react";
import { IconButton } from "./IconButton";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("IconButton", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <IconButton label="Settings" icon={<Settings />} shortcut="g s" />
        <IconButton label="Settings" icon={<Settings />} variant="secondary" disabled />
      </div>
    ));
  });

  it("uses the label as its accessible name and runs onClick", async () => {
    const user = userEvent.setup();
    const onClick = vi.fn();
    render(<IconButton label="Open settings" icon={<Settings />} onClick={onClick} />);
    await user.click(screen.getByRole("button", { name: "Open settings" }));
    expect(onClick).toHaveBeenCalled();
  });
});
