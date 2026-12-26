import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Pagination } from "./Pagination";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("Pagination", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <Pagination prevCursor="c1" nextCursor="c3" onPageChange={() => {}} summary="Showing 51–100" limit={50} limitOptions={[25, 50, 100]} onLimitChange={() => {}} />
    ));
  });

  it("moves by cursor and locks Previous on the first page", async () => {
    const user = userEvent.setup();
    const onPage = vi.fn();
    render(<Pagination prevCursor={null} nextCursor="abc" onPageChange={onPage} />);
    expect(screen.getByRole("button", { name: "Previous" })).toHaveAttribute("aria-disabled", "true");
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(onPage).toHaveBeenCalledWith("abc", "next");
  });
});
