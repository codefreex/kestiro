import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { ProofLabel } from "./ProofLabel";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("ProofLabel", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <ProofLabel proof="verified" explain />
        <ProofLabel proof="likely" />
        <ProofLabel proof="lead" />
      </div>
    ));
  });

  it("uses text plus a shape for each proof level", () => {
    render(
      <div>
        <ProofLabel proof="verified" />
        <ProofLabel proof="likely" />
        <ProofLabel proof="lead" />
      </div>,
    );
    expect(screen.getByText("Confirmed")).toBeInTheDocument();
    expect(screen.getByText("Likely")).toBeInTheDocument();
    expect(screen.getByText("Unconfirmed")).toBeInTheDocument();
    const shapes = Array.from(document.querySelectorAll("[data-shape]")).map((n) => n.getAttribute("data-shape"));
    expect(shapes).toEqual(["check-filled", "half-circle", "dot"]);
  });
});
