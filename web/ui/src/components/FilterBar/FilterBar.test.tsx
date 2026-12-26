import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { FilterBar, parseFilterQuery, serializeFilters, type Filter } from "./FilterBar";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

const filters: Filter[] = [
  { id: "a", field: "severity", operator: "is", value: "critical" },
  { id: "b", field: "label", operator: "is not", value: "lead" },
];

describe("FilterBar", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <FilterBar
        filters={filters}
        onFiltersChange={() => {}}
        views={[{ id: "v1", name: "My criticals" }, { id: "v2", name: "Team: payments", note: "Shared with the team" }]}
        activeViewId="v1"
        onSaveView={() => {}}
        density="comfortable"
        onDensityChange={() => {}}
      />
    ));
  });

  it("round-trips the query language", () => {
    const parsed = parseFilterQuery('severity:critical -label:lead repo~pay created>2026-01-01 "open redirect"');
    expect(parsed.map(({ field, operator, value }) => ({ field, operator, value }))).toEqual([
      { field: "severity", operator: "is", value: "critical" },
      { field: "label", operator: "is not", value: "lead" },
      { field: "repo", operator: "contains", value: "pay" },
      { field: "created", operator: "after", value: "2026-01-01" },
      { field: "text", operator: "contains", value: "open redirect" },
    ]);
    expect(serializeFilters(filters)).toBe("severity:critical -label:lead");
  });

  it("keeps chips and query in sync; removing and clearing work", async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();
    const onClear = vi.fn();
    render(<FilterBar filters={filters} onFiltersChange={onChange} onClear={onClear} />);
    expect(screen.getByRole("searchbox", { name: "Filter query" })).toHaveValue("severity:critical -label:lead");
    await user.click(screen.getByRole("button", { name: "Remove filter Severity is critical" }));
    expect(onChange).toHaveBeenLastCalledWith([filters[1]]);
    await user.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(onChange).toHaveBeenLastCalledWith([]);
    expect(onClear).toHaveBeenCalledWith(filters);
    const q = screen.getByRole("searchbox", { name: "Filter query" });
    await user.clear(q);
    await user.type(q, "repo:payments{enter}");
    expect(onChange.mock.lastCall?.[0]).toMatchObject([{ field: "repo", operator: "is", value: "payments" }]);
  });
});
