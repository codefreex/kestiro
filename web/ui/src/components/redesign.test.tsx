import { describe, expect, it, vi } from "vitest";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Badge } from "./Badge/Badge";
import { DataTable } from "./DataTable/DataTable";
import { StatusPill } from "./StatusPill/StatusPill";
import { ToastProvider, useToast } from "./Toast/Toast";
import { ShortcutKeys } from "./Kbd/Kbd";
import { formatShortcut } from "../lib/shortcuts";
import { expectAccessibleInBothThemes } from "../../test/a11y";

// Redesign (WP1) component upgrades: badge counts, the thinking loader, promise toasts, DataTable
// auto height, platform-aware key caps.

describe("Badge (redesign)", () => {
  it("caps counts at 99+ with tabular numbers and reads its sentence to screen readers", async () => {
    render(
      <div>
        <Badge tone="critical" count={3} srLabel="3 confirmed critical findings" data-testid="a" />
        <Badge tone="medium" count={250} srLabel="250 approvals waiting" data-testid="b" />
      </div>,
    );
    expect(screen.getByTestId("a")).toHaveTextContent("3");
    expect(screen.getByTestId("a").className).toMatch(/tabular-nums/);
    expect(screen.getByTestId("b")).toHaveTextContent("99+");
    expect(screen.getByText("250 approvals waiting")).toHaveClass("sr-only");
  });

  it("live dot and countdown ring, accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <Badge live count={7} srLabel="7 agents guarded" />
        <Badge tone="medium" count={2} countdown={{ left: 120, total: 900 }} srLabel="2 approvals waiting, next one expires in 2 minutes" />
      </div>
    ));
    render(<Badge tone="medium" count={2} countdown={{ left: 450, total: 900 }} />);
    expect(document.querySelector("[data-countdown]")).toHaveAttribute("data-countdown", "50");
  });
});

describe("StatusPill thinking loader", () => {
  it("shows a spinner and a pulsing label while running, then settles on a drawn check", () => {
    const { rerender, container } = render(
      <StatusPill status="running" thinking>
        Proving 3 findings
      </StatusPill>,
    );
    expect(container.querySelector("[data-thinking]")).not.toBeNull();
    expect(container.querySelector("svg.animate-k-spin")).not.toBeNull();
    expect(screen.getByText("Proving 3 findings")).toHaveClass("animate-k-shimmer");
    rerender(
      <StatusPill status="done" thinking>
        Proved 3 findings
      </StatusPill>,
    );
    expect(container.querySelector("svg.animate-k-spin")).toBeNull();
    expect(container.querySelector("[data-check]")).not.toBeNull();
    expect(screen.getByText("Proved 3 findings")).not.toHaveClass("animate-k-shimmer");
  });
});

function PromiseButton({ work }: { work: () => Promise<string> }) {
  const toast = useToast();
  return (
    <button
      type="button"
      onClick={() => {
        void toast.promise(work(), { loading: "Opening a pull request…", success: (v) => `Opened ${v}`, error: "Could not open the pull request", errorDescription: "The fix is kept. Try again." }).catch(() => {});
      }}
    >
      Open PR
    </button>
  );
}

describe("Toast promise", () => {
  it("spinner while it runs, then the same toast turns into the result", async () => {
    let resolve!: (v: string) => void;
    const user = userEvent.setup();
    render(
      <ToastProvider>
        <PromiseButton work={() => new Promise((r) => (resolve = r))} />
      </ToastProvider>,
    );
    await user.click(screen.getByRole("button", { name: "Open PR" }));
    const loading = await screen.findByText("Opening a pull request…");
    const toast = loading.closest("[data-tone]")!;
    expect(toast).toHaveAttribute("data-tone", "loading");
    expect(toast).toHaveAttribute("aria-busy", "true");
    await act(async () => resolve("PR #41"));
    await waitFor(() => expect(screen.getByText("Opened PR #41")).toBeInTheDocument());
    expect(screen.queryByText("Opening a pull request…")).not.toBeInTheDocument();
    expect(screen.getByText("Opened PR #41").closest("[data-tone]")).toHaveAttribute("data-tone", "success");
    expect(screen.getAllByRole("status")).toHaveLength(1);
  });

  it("an error replaces the spinner and stays until dismissed", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      let reject!: (e: unknown) => void;
      const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
      render(
        <ToastProvider>
          <PromiseButton work={() => new Promise((_, r) => (reject = r))} />
        </ToastProvider>,
      );
      await user.click(screen.getByRole("button", { name: "Open PR" }));
      await screen.findByText("Opening a pull request…");
      await act(async () => reject(new Error("422")));
      const alert = await screen.findByRole("alert");
      expect(alert).toHaveTextContent("Could not open the pull request");
      expect(alert).toHaveTextContent("The fix is kept. Try again.");
      await act(async () => {
        vi.advanceTimersByTime(30_000);
      });
      expect(screen.getByRole("alert")).toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("DataTable auto height", () => {
  const rows = Array.from({ length: 3 }, (_, i) => ({ id: `r${i}`, name: `Row ${i}` }));
  const columns = [{ id: "name", header: "Name", cell: (r: { name: string }) => r.name }];

  it("fits its rows (no fixed 480px box) and stops at the bottom of the viewport", () => {
    vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockReturnValue({ top: 200, height: 0, width: 800, left: 0, right: 800, bottom: 200, x: 0, y: 200, toJSON: () => ({}) } as DOMRect);
    const innerHeight = window.innerHeight;
    Object.defineProperty(window, "innerHeight", { configurable: true, value: 900 });
    try {
      render(<DataTable aria-label="Rows" rows={rows} columns={columns} getRowId={(r) => r.id} />);
      const scroller = screen.getByRole("grid").parentElement!;
      expect(scroller).toHaveAttribute("data-height", "auto");
      expect(scroller.style.height).toBe("");
      // 900 viewport − 200 from the top − 24 margin.
      expect(scroller.style.maxHeight).toBe("676px");
    } finally {
      Object.defineProperty(window, "innerHeight", { configurable: true, value: innerHeight });
    }
  });

  it("never caps below 240px, and a fixed height still works for panels", () => {
    vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockReturnValue({ top: 850, height: 0, width: 800, left: 0, right: 800, bottom: 850, x: 0, y: 850, toJSON: () => ({}) } as DOMRect);
    Object.defineProperty(window, "innerHeight", { configurable: true, value: 900 });
    const r = render(<DataTable aria-label="Rows" rows={rows} columns={columns} getRowId={(row) => row.id} />);
    expect(screen.getByRole("grid").parentElement!.style.maxHeight).toBe("240px");
    r.unmount();
    render(<DataTable aria-label="Rows" rows={rows} columns={columns} getRowId={(row) => row.id} height={300} />);
    const scroller = screen.getByRole("grid").parentElement!;
    expect(scroller).toHaveAttribute("data-height", "fixed");
    expect(scroller.style.height).toBe("300px");
  });

  it("has a sticky glass header", () => {
    render(<DataTable aria-label="Rows" rows={rows} columns={columns} getRowId={(r) => r.id} />);
    expect(screen.getByRole("grid").querySelector("thead")!.className).toMatch(/sticky.*bg-glass-overlay/);
  });
});

describe("Kbd", () => {
  it("is platform-aware: ⌘ on macOS, Ctrl elsewhere", () => {
    expect(formatShortcut("mod+shift+.", true)).toBe("⌘ ⇧ .");
    expect(formatShortcut("mod+shift+.", false)).toBe("Ctrl Shift .");
    render(<ShortcutKeys keys="mod+k" />);
    expect(screen.getByRole("img", { name: /^(Ctrl|⌘) K$/ })).toBeInTheDocument();
  });
});
