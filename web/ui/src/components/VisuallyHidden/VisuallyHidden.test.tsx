import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { VisuallyHidden } from "./VisuallyHidden";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("VisuallyHidden", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <button type="button">
        <VisuallyHidden>Close the panel</VisuallyHidden>×
      </button>
    ));
  });

  it("stays in the accessibility tree", () => {
    render(
      <button type="button">
        <VisuallyHidden>Close the panel</VisuallyHidden>×
      </button>,
    );
    expect(screen.getByRole("button", { name: /Close the panel/ })).toBeInTheDocument();
  });
});
