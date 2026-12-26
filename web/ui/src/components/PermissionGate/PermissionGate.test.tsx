import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { PermissionGate, ReadOnlyBanner } from "./PermissionGate";
import { Button } from "../Button/Button";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("PermissionGate", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <PermissionGate allowed={false} grantedBy="Owners" reason="Billing changes need the Owner role." onRequestAccess={() => {}}>
          <Button>Change plan</Button>
        </PermissionGate>
        <ReadOnlyBanner role="Auditor" />
      </div>
    ));
  });

  it("keeps the locked control visible and focusable, explains who can grant it, and blocks the action", async () => {
    const user = userEvent.setup();
    const onClick = vi.fn();
    const onRequest = vi.fn();
    render(
      <PermissionGate allowed={false} grantedBy="Owners" onRequestAccess={onRequest}>
        <Button onClick={onClick}>Change plan</Button>
      </PermissionGate>,
    );
    const btn = screen.getByRole("button", { name: "Change plan" });
    expect(btn).toHaveAttribute("aria-disabled", "true");
    expect(btn).toHaveAccessibleDescription(/Owners can do this/);
    btn.focus();
    expect(btn).toHaveFocus();
    await user.click(btn);
    expect(onClick).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Request access" }));
    expect(onRequest).toHaveBeenCalled();
  });

  it("passes the control through when allowed", async () => {
    const user = userEvent.setup();
    const onClick = vi.fn();
    render(
      <PermissionGate allowed grantedBy="Owners">
        <Button onClick={onClick}>Change plan</Button>
      </PermissionGate>,
    );
    await user.click(screen.getByRole("button", { name: "Change plan" }));
    expect(onClick).toHaveBeenCalled();
    expect(screen.queryByText(/can do this/)).not.toBeInTheDocument();
  });
});
