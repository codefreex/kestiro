import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { Breadcrumbs } from "./Breadcrumbs";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

const items = [{ label: "acme", href: "/" }, { label: "Findings", href: "/findings" }, { label: "Finding 12" }];

describe("Breadcrumbs", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => <Breadcrumbs items={items} />);
  });

  it("marks the last item as the current page", () => {
    render(<Breadcrumbs items={items} />);
    expect(screen.getByText("Finding 12")).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("link", { name: "Findings" })).toHaveAttribute("href", "/findings");
  });
});
