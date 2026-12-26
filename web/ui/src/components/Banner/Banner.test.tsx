import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Banner } from "./Banner";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("Banner", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <Banner tone="info" title="Guard is in monitor mode">Nothing is blocked yet.</Banner>
        <Banner tone="warn">3 approvals are waiting.</Banner>
        <Banner tone="danger" onDismiss={() => {}}>Agents are stopped.</Banner>
        <Banner tone="success">Fixed and verified.</Banner>
      </div>
    ));
  });

  it("can be dismissed", async () => {
    const user = userEvent.setup();
    const onDismiss = vi.fn();
    render(<Banner onDismiss={onDismiss}>Hi</Banner>);
    await user.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(onDismiss).toHaveBeenCalled();
  });
});
