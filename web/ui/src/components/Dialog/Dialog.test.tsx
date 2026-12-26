import { describe, expect, it } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Dialog } from "./Dialog";
import { Button } from "../Button/Button";
import { THEMES, expectNoAxeViolations, renderInTheme } from "../../../test/a11y";

describe("Dialog", () => {
  it("is accessible when open, in both themes", async () => {
    for (const theme of THEMES) {
      const r = renderInTheme(
        <Dialog defaultOpen title="Rename workspace" description="Everyone in the workspace sees the new name." footer={<Button variant="primary">Rename workspace</Button>}>
          <p>Body</p>
        </Dialog>,
        theme,
      );
      await screen.findByRole("dialog", { name: "Rename workspace" });
      await expectNoAxeViolations();
      r.unmount();
    }
  });

  it("opens from its trigger, closes with Escape and returns focus", async () => {
    const user = userEvent.setup();
    render(<Dialog trigger={<Button>Rename</Button>} title="Rename workspace" />);
    const trigger = screen.getByRole("button", { name: "Rename" });
    await user.click(trigger);
    expect(await screen.findByRole("dialog", { name: "Rename workspace" })).toBeInTheDocument();
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    await waitFor(() => expect(trigger).toHaveFocus());
  });
});
