import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen } from "@testing-library/react";
import { LoadingState } from "./LoadingState";
import { expectNoAxeViolations, THEMES, renderInTheme } from "../../../test/a11y";

describe("LoadingState", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("shows nothing before 250 ms, then the indicator", () => {
    render(<LoadingState loading label="Loading findings" />);
    expect(screen.queryByText("Loading findings")).not.toBeInTheDocument();
    act(() => vi.advanceTimersByTime(240));
    expect(screen.queryByText("Loading findings")).not.toBeInTheDocument();
    act(() => vi.advanceTimersByTime(20));
    expect(screen.getByText("Loading findings")).toBeInTheDocument();
  });

  it("never flashes when loading ends before 250 ms", () => {
    const { rerender } = render(
      <LoadingState loading label="Loading findings">
        <p>Loaded</p>
      </LoadingState>,
    );
    act(() => vi.advanceTimersByTime(100));
    rerender(
      <LoadingState loading={false} label="Loading findings">
        <p>Loaded</p>
      </LoadingState>,
    );
    act(() => vi.advanceTimersByTime(500));
    expect(screen.queryByText("Loading findings")).not.toBeInTheDocument();
    expect(screen.getByText("Loaded")).toBeInTheDocument();
  });

  it("is accessible in both themes, each variant", async () => {
    for (const theme of THEMES) {
      for (const variant of ["spinner", "skeleton", "table"] as const) {
        const r = renderInTheme(<LoadingState loading variant={variant} label="Loading findings" />, theme);
        act(() => vi.advanceTimersByTime(300));
        expect(screen.getByRole("status")).toBeInTheDocument();
        vi.useRealTimers();
        await expectNoAxeViolations();
        vi.useFakeTimers();
        r.unmount();
      }
    }
  });
});
