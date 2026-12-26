import { afterEach, describe, expect, it } from "vitest";
import { render, screen, within } from "@testing-library/react";
import { DataTable } from "./DataTable";
import { THEMES, expectNoAxeViolations, renderInTheme } from "../../../test/a11y";

// Redesign spec 1.5 (L-1): on phones a table must not be a scroll area inside the scrolling page.
const original = window.matchMedia;
function phone(on: boolean, width = 390) {
  window.matchMedia = ((query: string) => ({
    matches: on && Number(/max-width: (\d+)px/.exec(query)?.[1] ?? 0) >= width,
    media: query,
    onchange: null,
    addListener: () => {},
    removeListener: () => {},
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => false,
  })) as typeof window.matchMedia;
}
afterEach(() => {
  window.matchMedia = original;
});

const columns = [{ id: "name", header: "Name", cell: (r: { name: string }) => r.name }];
const rows = (n: number) => Array.from({ length: n }, (_, i) => ({ id: `r${i}`, name: `Row ${i}` }));

describe("DataTable on phones", () => {
  it("grows with its rows and lets the page scroll (no inner cap)", () => {
    phone(true);
    render(<DataTable aria-label="Rows" rows={rows(30)} columns={columns} getRowId={(r) => r.id} />);
    const scroller = screen.getByRole("grid").parentElement!;
    expect(scroller).toHaveAttribute("data-scroll", "page");
    expect(scroller.style.maxHeight).toBe("");
    expect(scroller.style.height).toBe("");
  });

  it("keeps the viewport cap on wider screens, and for virtualized tables on phones", () => {
    phone(false);
    const r = render(<DataTable aria-label="Rows" rows={rows(30)} columns={columns} getRowId={(row) => row.id} />);
    expect(screen.getByRole("grid").parentElement!).toHaveAttribute("data-scroll", "inside");
    expect(screen.getByRole("grid").parentElement!.style.maxHeight).not.toBe("");
    r.unmount();
    phone(true);
    render(<DataTable aria-label="Rows" rows={rows(300)} columns={columns} getRowId={(row) => row.id} />);
    expect(screen.getByRole("grid").parentElement!).toHaveAttribute("data-scroll", "inside");
  });

  it("a fixed height for a panel still applies on phones", () => {
    phone(true);
    render(<DataTable aria-label="Rows" rows={rows(5)} columns={columns} getRowId={(r) => r.id} height={300} />);
    expect(screen.getByRole("grid").parentElement!.style.height).toBe("300px");
  });

  // ADM-01: on a phone a seven-column table cut every header and cell to two or three letters.
  type Org = { id: string; name: string; slug: string; plan: string; status: string; region: string };
  const orgs: Org[] = [
    { id: "o1", name: "Globex Corporation", slug: "globex", plan: "Business", status: "Trial", region: "United States" },
    { id: "o2", name: "Initech", slug: "initech", plan: "Team", status: "Payment failed", region: "Europe" },
  ];
  const orgColumns = [
    { id: "name", header: "Organization", cell: (o: Org) => o.name, sortValue: (o: Org) => o.name, minWidth: 140 },
    { id: "slug", header: "Short name", cell: (o: Org) => o.slug, mono: true, hideBelow: "md" as const },
    { id: "plan", header: "Plan", cell: (o: Org) => o.plan, sortValue: (o: Org) => o.plan },
    { id: "status", header: "Subscription", cell: (o: Org) => o.status, hideBelow: "sm" as const },
    { id: "region", header: "Data location", cell: (o: Org) => o.region, hideBelow: "lg" as const },
  ];

  it("hideBelow drops columns on a phone and shows their values under the first column", () => {
    phone(true, 390);
    render(<DataTable aria-label="Organizations" rows={orgs} columns={orgColumns} getRowId={(o) => o.id} />);
    expect(screen.getAllByRole("columnheader").map((h) => h.textContent)).toEqual(["Organization", "Plan"]);
    const grid = screen.getByRole("grid");
    expect(grid).toHaveAttribute("data-hidden-columns", "slug status region");
    const first = screen.getAllByRole("row")[1]!;
    const cells = first.querySelectorAll("[role=gridcell]");
    expect(cells).toHaveLength(2);
    // Nothing is lost: the hidden values sit on a second line, each named for screen readers.
    expect(cells[0]).toHaveTextContent("Globex Corporation");
    const extra = cells[0]!.querySelector("[data-hidden-values]")!;
    expect(extra).toHaveTextContent("Short name: globex");
    expect(extra).toHaveTextContent("Subscription: Trial");
    expect(extra).toHaveTextContent("Data location: United States");
    expect(cells[1]).toHaveTextContent("Business");
  });

  it("hideBelow follows the breakpoints: md hides under 900px, lg under 1100px, nothing at 1440px", () => {
    phone(true, 1000);
    const r = render(<DataTable aria-label="Organizations" rows={orgs} columns={orgColumns} getRowId={(o) => o.id} />);
    expect(screen.getAllByRole("columnheader").map((h) => h.textContent)).toEqual(["Organization", "Short name", "Plan", "Subscription"]);
    r.unmount();
    phone(false);
    render(<DataTable aria-label="Organizations" rows={orgs} columns={orgColumns} getRowId={(o) => o.id} />);
    expect(screen.getAllByRole("columnheader")).toHaveLength(5);
    expect(screen.getByRole("grid")).not.toHaveAttribute("data-hidden-columns");
    expect(document.querySelector("[data-hidden-values]")).toBeNull();
  });

  it("headers end with an ellipsis instead of overlapping, and the table keeps a minimum width", () => {
    phone(true, 390);
    render(<DataTable aria-label="Organizations" rows={orgs} columns={orgColumns} getRowId={(o) => o.id} selectable />);
    const header = screen.getByRole("columnheader", { name: /Organization/ });
    expect(header).toHaveClass("overflow-hidden", "text-ellipsis", "whitespace-nowrap");
    expect(header).toHaveAttribute("title", "Organization");
    expect(within(header).getByText("Organization")).toHaveClass("truncate");
    // 40 (checkbox) + 140 (name) + 88 (plan): it scrolls sideways before it squeezes.
    expect(screen.getByRole("grid").style.minWidth).toBe("268px");
  });

  it("the phone layout with hidden columns is accessible in both themes", async () => {
    phone(true, 390);
    for (const theme of THEMES) {
      const r = renderInTheme(<DataTable aria-label="Organizations" rows={orgs} columns={orgColumns} getRowId={(o) => o.id} selectable />, theme);
      await expectNoAxeViolations();
      r.unmount();
    }
  });
});
