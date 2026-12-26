import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { PageHeader } from "./PageHeader";
import { Button } from "../Button/Button";
import { EnvironmentBadge } from "../Badge/Badge";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("PageHeader", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <PageHeader
        title="Findings"
        description="Everything Kestiro found in this workspace."
        breadcrumbs={[{ label: "acme", href: "/" }, { label: "Findings" }]}
        meta={<EnvironmentBadge environment="production" />}
        actions={<Button variant="primary">Scan now</Button>}
      />
    ));
  });

  it("renders one h1", () => {
    render(<PageHeader title="Findings" />);
    expect(screen.getAllByRole("heading", { level: 1 })).toHaveLength(1);
  });

  // ADM-12: on a phone the button sat beside the title and squeezed it.
  it("stacks the actions under the description below 640px, side by side from 640px", () => {
    render(<PageHeader title="Staff" description="Staff accounts and roles." actions={<Button variant="primary">Add staff member</Button>} />);
    const row = document.querySelector('[data-slot="page-header-row"]')!;
    expect(row).toHaveClass("flex-col", "sm:flex-row");
    expect(row).not.toHaveClass("flex-row");
    const actions = document.querySelector('[data-slot="page-header-actions"]')!;
    const description = screen.getByText("Staff accounts and roles.");
    // In reading order the actions come after the description.
    expect(description.compareDocumentPosition(actions) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(row.firstElementChild).toHaveClass("w-full", "sm:w-auto", "sm:flex-1");
  });
});
