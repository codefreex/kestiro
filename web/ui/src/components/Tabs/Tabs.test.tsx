import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Tabs } from "./Tabs";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

const items = [
  { value: "preview", label: "Preview", content: <p>Preview body</p> },
  { value: "versions", label: "Versions", count: 3, content: <p>Versions body</p> },
  { value: "history", label: "History", content: <p>History body</p> },
];

describe("Tabs", () => {
  it("is accessible in both themes, both variants", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <Tabs aria-label="Artifact" items={items} />
        <Tabs aria-label="Layout" variant="segmented" items={[{ value: "u", label: "Unified" }, { value: "s", label: "Split" }]} />
      </div>
    ));
  });

  it("switches panels by click and arrow keys", async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();
    render(<Tabs aria-label="Artifact" items={items} onValueChange={onChange} />);
    await user.click(screen.getByRole("tab", { name: /Versions/ }));
    expect(onChange).toHaveBeenLastCalledWith("versions");
    await waitFor(() => expect(screen.getByRole("tabpanel")).toHaveTextContent("Versions body"));
    await user.keyboard("{ArrowRight}");
    expect(screen.getByRole("tab", { name: "History" })).toHaveFocus();
  });
});
