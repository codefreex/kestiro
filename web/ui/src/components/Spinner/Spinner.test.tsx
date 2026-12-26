import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { Spinner } from "./Spinner";
import { VisuallyHidden } from "../VisuallyHidden/VisuallyHidden";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("Spinner and VisuallyHidden", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <Spinner label="Loading" />
        <Spinner />
        <VisuallyHidden>Only for screen readers</VisuallyHidden>
      </div>
    ));
  });

  it("names itself only when it stands alone", () => {
    render(<Spinner label="Loading findings" />);
    expect(screen.getByRole("img", { name: "Loading findings" })).toBeInTheDocument();
  });
});
