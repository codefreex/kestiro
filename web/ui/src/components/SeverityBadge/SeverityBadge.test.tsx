import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { SeverityBadge, type Severity } from "./SeverityBadge";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

const all: Severity[] = ["critical", "high", "medium", "low", "info"];

describe("SeverityBadge", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        {all.map((s) => (
          <SeverityBadge key={s} severity={s} />
        ))}
      </div>
    ));
  });

  it("always shows the word and a distinct shape (never color alone)", () => {
    render(
      <div>
        {all.map((s) => (
          <SeverityBadge key={s} severity={s} />
        ))}
      </div>,
    );
    for (const word of ["Critical", "High", "Medium", "Low", "Info"]) expect(screen.getByText(word)).toBeInTheDocument();
    const shapes = Array.from(document.querySelectorAll("[data-shape]")).map((n) => n.getAttribute("data-shape"));
    expect(new Set(shapes).size).toBe(5);
  });
});
