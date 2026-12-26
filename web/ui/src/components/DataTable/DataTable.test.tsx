import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { DataTable, type DataTableColumn } from "./DataTable";
import { Button } from "../Button/Button";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

interface Row {
  id: string;
  title: string;
  score: number;
}

const rows: Row[] = [
  { id: "f1", title: "SQL injection in /refunds", score: 9 },
  { id: "f2", title: "Open redirect in /login", score: 5 },
  { id: "f3", title: "Weak webhook signature", score: 7 },
];

const columns: DataTableColumn<Row>[] = [
  { id: "title", header: "Finding", cell: (r) => r.title, sortValue: (r) => r.title },
  { id: "score", header: "Score", cell: (r) => r.score, sortValue: (r) => r.score, align: "right" },
  { id: "id", header: "Id", cell: (r) => r.id, mono: true },
];

const bodyTitles = () =>
  screen
    .getAllByRole("row")
    .slice(1)
    .map((r) => within(r).getAllByRole("gridcell").at(-3)?.textContent);

describe("DataTable", () => {
  it("is accessible in both themes, with selection and the bulk bar", async () => {
    await expectAccessibleInBothThemes(() => (
      <DataTable
        aria-label="Findings"
        rows={rows}
        columns={columns}
        getRowId={(r) => r.id}
        selectable
        defaultSelectedIds={new Set(["f1"])}
        rowLabel={(r) => `Select ${r.title}`}
        bulkActions={() => <Button size="sm">Fix selected</Button>}
      />
    ));
  });

  it("sorts by a column and sets aria-sort", async () => {
    const user = userEvent.setup();
    render(<DataTable aria-label="Findings" rows={rows} columns={columns} getRowId={(r) => r.id} />);
    await user.click(screen.getByRole("button", { name: /Score/ }));
    expect(screen.getByRole("columnheader", { name: /Score/ })).toHaveAttribute("aria-sort", "ascending");
    const scoreCells = () => screen.getAllByRole("row").slice(1).map((r) => within(r).getAllByRole("gridcell")[1]!.textContent);
    expect(scoreCells()).toEqual(["5", "7", "9"]);
    await user.click(screen.getByRole("button", { name: /Score/ }));
    expect(scoreCells()).toEqual(["9", "7", "5"]);
    expect(screen.getByRole("columnheader", { name: /Score/ })).toHaveAttribute("aria-sort", "descending");
  });

  // Regression: the sort buttons were about 20 px tall, under the WCAG 2.2 24 px target size; axe
  // only passed while the spacing around them was wide enough.
  it("gives sort buttons at least the 24 px target height", () => {
    render(<DataTable aria-label="Findings" rows={rows} columns={columns} getRowId={(r) => r.id} />);
    for (const name of [/Finding/, /Score/]) expect(screen.getByRole("button", { name })).toHaveClass("min-h-6");
  });

  it("supports j/k, x, Shift+j, Enter and Escape", () => {
    const onOpen = vi.fn();
    const onSel = vi.fn();
    render(
      <DataTable aria-label="Findings" rows={rows} columns={columns} getRowId={(r) => r.id} selectable onRowOpen={onOpen} onSelectionChange={onSel} />,
    );
    const grid = screen.getByRole("grid", { name: "Findings" });
    grid.focus();
    fireEvent.keyDown(grid, { key: "j" });
    fireEvent.keyDown(grid, { key: "x" });
    expect(onSel).toHaveBeenLastCalledWith(new Set(["f2"]));
    fireEvent.keyDown(grid, { key: "J", shiftKey: true });
    expect(onSel).toHaveBeenLastCalledWith(new Set(["f2", "f3"]));
    expect(screen.getByRole("region", { name: "Bulk actions" })).toHaveTextContent("2 selected");
    fireEvent.keyDown(grid, { key: "k" });
    fireEvent.keyDown(grid, { key: "Enter" });
    expect(onOpen).toHaveBeenCalledWith(rows[1]);
    fireEvent.keyDown(grid, { key: "Escape" });
    expect(onSel).toHaveBeenLastCalledWith(new Set());
    expect(bodyTitles()).toHaveLength(3);
  });

  it("virtualizes 10,000 rows: renders a small window, keeps the full row count for assistive tech", () => {
    const big: Row[] = Array.from({ length: 10_000 }, (_, i) => ({ id: `r${i}`, title: `Finding ${i}`, score: i % 10 }));
    const t0 = performance.now();
    render(<DataTable aria-label="Findings" rows={big} columns={columns} getRowId={(r) => r.id} height={480} />);
    const elapsed = performance.now() - t0;
    const grid = screen.getByRole("grid", { name: "Findings" });
    expect(grid).toHaveAttribute("aria-rowcount", "10001");
    const rendered = screen.getAllByRole("row").length - 1;
    expect(rendered).toBeGreaterThan(0);
    expect(rendered).toBeLessThan(100);
    expect(elapsed).toBeLessThan(3000);
    // Moving to the end brings the last row into the rendered window.
    grid.focus();
    fireEvent.keyDown(grid, { key: "End" });
    expect(document.querySelector('[data-row-index="9999"]')).not.toBeNull();
  });
});
