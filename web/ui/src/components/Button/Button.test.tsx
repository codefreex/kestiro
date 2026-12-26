import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Plus } from "lucide-react";
import { Button } from "./Button";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("Button", () => {
  it("renders every variant and size accessibly in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <Button variant="primary">Open fix PR</Button>
        <Button>Export</Button>
        <Button variant="ghost" size="sm">
          Copy link
        </Button>
        <Button variant="danger" size="lg" icon={<Plus aria-hidden />}>
          Revoke token
        </Button>
        <Button loading loadingLabel="Scanning…">
          Scan now
        </Button>
        <Button disabled>Delete workspace</Button>
      </div>
    ));
  });

  it("calls onClick, and ignores clicks while disabled or loading but stays focusable", async () => {
    const user = userEvent.setup();
    const onClick = vi.fn();
    const { rerender } = render(<Button onClick={onClick}>Open fix PR</Button>);
    await user.click(screen.getByRole("button", { name: "Open fix PR" }));
    expect(onClick).toHaveBeenCalledTimes(1);

    rerender(
      <Button onClick={onClick} disabled>
        Open fix PR
      </Button>,
    );
    const locked = screen.getByRole("button", { name: "Open fix PR" });
    expect(locked).toHaveAttribute("aria-disabled", "true");
    locked.focus();
    expect(locked).toHaveFocus();
    await user.click(locked);
    expect(onClick).toHaveBeenCalledTimes(1);

    rerender(
      <Button onClick={onClick} loading loadingLabel="Opening…">
        Open fix PR
      </Button>,
    );
    const busy = screen.getByRole("button");
    expect(busy).toHaveAttribute("aria-busy", "true");
    expect(busy).toHaveTextContent("Opening…");
    await user.click(busy);
    expect(onClick).toHaveBeenCalledTimes(1);
  });
});
