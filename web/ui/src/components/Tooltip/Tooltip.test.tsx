import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Tooltip } from "./Tooltip";
import { expectAccessibleInBothThemes, expectNoAxeViolations } from "../../../test/a11y";

describe("Tooltip", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <Tooltip content="Search" shortcut="mod+k">
        <button type="button">Find</button>
      </Tooltip>
    ));
  });

  it("shows on keyboard focus", async () => {
    const user = userEvent.setup();
    render(
      <Tooltip content="Search everything" delay={0}>
        <button type="button">Find</button>
      </Tooltip>,
    );
    await user.tab();
    expect(await screen.findByText("Search everything")).toBeInTheDocument();
    await expectNoAxeViolations();
  });
});
