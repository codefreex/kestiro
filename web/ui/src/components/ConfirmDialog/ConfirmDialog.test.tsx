import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ConfirmDialog } from "./ConfirmDialog";
import { THEMES, expectNoAxeViolations, renderInTheme } from "../../../test/a11y";

describe("ConfirmDialog", () => {
  it("is accessible in both themes", async () => {
    for (const theme of THEMES) {
      const r = renderInTheme(
        <ConfirmDialog
          defaultOpen
          title="Delete workspace acme-prod?"
          description="Findings, proofs and settings are removed."
          undoNote="This cannot be undone."
          confirmLabel="Delete workspace"
          confirmText="acme-prod"
          onConfirm={() => {}}
        />,
        theme,
      );
      await screen.findByRole("alertdialog");
      await expectNoAxeViolations();
      r.unmount();
    }
  });

  it("only confirms after the exact text is typed", async () => {
    const user = userEvent.setup();
    const onConfirm = vi.fn();
    render(
      <ConfirmDialog defaultOpen title="Delete workspace acme-prod?" confirmLabel="Delete workspace" confirmText="acme-prod" onConfirm={onConfirm} />,
    );
    const confirm = await screen.findByRole("button", { name: "Delete workspace" });
    await user.click(confirm);
    expect(onConfirm).not.toHaveBeenCalled();
    expect(confirm).toHaveAttribute("aria-disabled", "true");
    await user.type(screen.getByLabelText(/to confirm/), "acme-prod");
    await user.click(confirm);
    expect(onConfirm).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());
  });

  it("shows the loading label while an async confirm runs, and errors keep the dialog open", async () => {
    const user = userEvent.setup();
    let reject!: (e: Error) => void;
    const onConfirm = vi.fn(() => new Promise<void>((_, r) => (reject = r)));
    render(<ConfirmDialog defaultOpen title="Revoke token?" confirmLabel="Revoke token" confirmingLabel="Revoking…" onConfirm={onConfirm} />);
    await user.click(await screen.findByRole("button", { name: "Revoke token" }));
    expect(await screen.findByText("Revoking…")).toBeInTheDocument();
    reject(new Error("The token service did not answer. The token still works."));
    expect(await screen.findByRole("alert")).toHaveTextContent("The token still works.");
    expect(screen.getByRole("alertdialog")).toBeInTheDocument();
  });
});
