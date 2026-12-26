import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ErrorState } from "./ErrorState";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("ErrorState", () => {
  it("is accessible in both themes, block and inline", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <ErrorState title="Could not load findings" description="Your filters are saved. Check the connection, then try again." onRetry={() => {}} reference="Request 7f2c91" />
        <ErrorState inline title="Could not load usage" onRetry={() => {}} />
      </div>
    ));
  });

  it("retries", async () => {
    const user = userEvent.setup();
    const onRetry = vi.fn();
    render(<ErrorState title="Could not load findings" onRetry={onRetry} />);
    expect(screen.getByRole("alert")).toHaveTextContent("Could not load findings");
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(onRetry).toHaveBeenCalled();
  });
});
