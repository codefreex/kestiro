import { describe, expect, it } from "vitest";
import { render } from "@testing-library/react";
import { Skeleton, SkeletonTable, SkeletonText } from "./Skeleton";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("Skeleton", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <Skeleton width={120} />
        <Skeleton circle width={28} height={28} />
        <SkeletonText lines={3} />
        <SkeletonTable rows={3} columns={4} />
      </div>
    ));
  });

  it("is hidden from screen readers", () => {
    const { container } = render(<SkeletonText lines={2} />);
    expect(container.firstElementChild).toHaveAttribute("aria-hidden", "true");
  });
});
