import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen, fireEvent } from "@testing-library/react";
import { ToastProvider, useToast, UNDO_WINDOW_MS, type ToastOptions } from "./Toast";
import { expectNoAxeViolations, THEMES, renderInTheme } from "../../../test/a11y";

function Fire({ opts }: { opts: ToastOptions }) {
  const toast = useToast();
  return (
    <button type="button" onClick={() => toast.show(opts)}>
      fire
    </button>
  );
}

describe("Toast", () => {
  it("is accessible in both themes", async () => {
    for (const theme of THEMES) {
      const r = renderInTheme(
        <ToastProvider>
          <Fire opts={{ title: "Opened PR #41", tone: "success", undo: () => {} }} />
        </ToastProvider>,
        theme,
      );
      fireEvent.click(screen.getByText("fire"));
      expect(screen.getByRole("status")).toHaveTextContent("Opened PR #41");
      await expectNoAxeViolations();
      r.unmount();
    }
  });

  describe("timing", () => {
    beforeEach(() => vi.useFakeTimers());
    afterEach(() => vi.useRealTimers());

    it("keeps Undo available for 10 seconds, then removes the toast", () => {
      const undo = vi.fn();
      render(
        <ToastProvider>
          <Fire opts={{ title: "Archived 3 findings", undo }} />
        </ToastProvider>,
      );
      fireEvent.click(screen.getByText("fire"));
      expect(UNDO_WINDOW_MS).toBe(10_000);
      act(() => vi.advanceTimersByTime(9_000));
      expect(screen.getByRole("button", { name: "Undo" })).toBeInTheDocument();
      act(() => vi.advanceTimersByTime(1_100));
      expect(screen.queryByText("Archived 3 findings")).not.toBeInTheDocument();
    });

    it("runs Undo and confirms it", async () => {
      const undo = vi.fn();
      render(
        <ToastProvider>
          <Fire opts={{ title: "Archived 3 findings", undo, undoneTitle: "Restored 3 findings" }} />
        </ToastProvider>,
      );
      fireEvent.click(screen.getByText("fire"));
      await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: "Undo" }));
      });
      expect(undo).toHaveBeenCalledTimes(1);
      expect(screen.getByText("Restored 3 findings")).toBeInTheDocument();
      expect(screen.queryByText("Archived 3 findings")).not.toBeInTheDocument();
    });

    it("keeps errors until dismissed, with role=alert", () => {
      render(
        <ToastProvider>
          <Fire opts={{ title: "Could not open PR", description: "Your patch is saved. Reconnect GitHub.", tone: "error" }} />
        </ToastProvider>,
      );
      fireEvent.click(screen.getByText("fire"));
      act(() => vi.advanceTimersByTime(60_000));
      expect(screen.getByRole("alert")).toHaveTextContent("Your patch is saved.");
      fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
      expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    });

    it("shows at most three, newest first", () => {
      function Many() {
        const t = useToast();
        return (
          <button type="button" onClick={() => [1, 2, 3, 4].forEach((n) => t.show({ title: `Saved view ${n}` }))}>
            many
          </button>
        );
      }
      render(
        <ToastProvider>
          <Many />
        </ToastProvider>,
      );
      fireEvent.click(screen.getByText("many"));
      const shown = screen.getAllByRole("status").map((n) => n.textContent);
      expect(shown).toHaveLength(3);
      expect(shown[0]).toContain("Saved view 4");
    });
  });
});
