import { afterEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { StopAgentsButton, StopAgentsDialog, type StopAgentsPlacement } from "./StopAgentsButton";
import { KillSwitch } from "../KillSwitch/KillSwitch";
import { ShortcutProvider } from "../../lib/shortcuts";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

const stop = () => ({ stopped: 7, ms: 400 });

function withShortcuts(ui: React.ReactElement) {
  return <ShortcutProvider>{ui}</ShortcutProvider>;
}

/** Pretend the person asked the system to reduce motion. */
function reduceMotion() {
  const original = window.matchMedia;
  window.matchMedia = ((query: string) => ({
    matches: query.includes("prefers-reduced-motion"),
    media: query,
    onchange: null,
    addListener: () => {},
    removeListener: () => {},
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => false,
  })) as typeof window.matchMedia;
  return () => {
    window.matchMedia = original;
  };
}

const chordDown = () =>
  act(() => {
    fireEvent.keyDown(window, { key: ">", code: "Period", ctrlKey: true, shiftKey: true });
  });
const chordUp = () =>
  act(() => {
    fireEvent.keyUp(window, { key: ">", code: "Period", ctrlKey: true, shiftKey: true });
  });

describe("StopAgentsButton", () => {
  afterEach(() => vi.useRealTimers());

  it.each<StopAgentsPlacement>(["pill", "icon", "slot"])("is accessible in both themes as a %s: armed, stopped, locked", async (variant) => {
    await expectAccessibleInBothThemes(() =>
      withShortcuts(
        <div>
          <StopAgentsButton variant={variant} onStop={stop} />
          <StopAgentsButton variant={variant} onStop={stop} state="stopped" result={{ stopped: 7, ms: 400 }} onResume={() => {}} chord={null} />
          <StopAgentsButton variant={variant} onStop={stop} locked={{ reason: "Your role cannot stop agents.", grantedBy: "An Owner or Admin can give you this." }} chord={null} />
        </div>,
      ),
    );
  });

  it("accessible name starts with Stop agents in every state", () => {
    render(
      withShortcuts(
        <div>
          <StopAgentsButton onStop={stop} />
          <StopAgentsButton onStop={stop} state="stopping" chord={null} />
          <StopAgentsButton onStop={stop} state="stopped" result={{ stopped: 7, ms: 400 }} chord={null} />
          <StopAgentsButton variant="icon" onStop={stop} state="stopped" chord={null} />
          <StopAgentsButton variant="slot" onStop={stop} state="stopped" chord={null} />
        </div>,
      ),
    );
    const buttons = screen.getAllByRole("button");
    expect(buttons).toHaveLength(5);
    for (const b of buttons) expect(b).toHaveAccessibleName(/^Stop agents/);
    expect(screen.getAllByRole("button", { name: /^Stop agents/ })[0]).toHaveAccessibleDescription(/Hold for 1 second, or hold Ctrl Shift \. for 1 second\./);
    expect(screen.getAllByRole("button", { name: /^Stop agents/ })[0]).not.toHaveAccessibleDescription(/\.\./);
  });

  it("a hold under 1000 ms does not fire; a full hold fires exactly once", async () => {
    vi.useFakeTimers();
    const onStop = vi.fn(stop);
    render(withShortcuts(<StopAgentsButton onStop={onStop} />));
    const btn = screen.getByRole("button", { name: "Stop agents" });
    fireEvent.pointerDown(btn, { button: 0 });
    expect(btn).toHaveAttribute("data-holding", "true");
    expect(btn).toHaveTextContent("Keep holding…");
    act(() => vi.advanceTimersByTime(999));
    fireEvent.pointerUp(btn);
    expect(btn).toHaveAttribute("data-holding", "false");
    act(() => vi.advanceTimersByTime(2000));
    expect(onStop).not.toHaveBeenCalled();

    fireEvent.pointerDown(btn, { button: 0 });
    await act(async () => {
      vi.advanceTimersByTime(1000);
    });
    expect(onStop).toHaveBeenCalledTimes(1);
    // Holding on after it fired does not fire again.
    await act(async () => {
      vi.advanceTimersByTime(3000);
    });
    expect(onStop).toHaveBeenCalledTimes(1);
    vi.useRealTimers();
    expect(await screen.findByRole("button", { name: /^Stop agents: 7 agents stopped in 0.4 s/ })).toBeInTheDocument();
  });

  it("leaving the button cancels the hold", () => {
    vi.useFakeTimers();
    const onStop = vi.fn(stop);
    render(withShortcuts(<StopAgentsButton onStop={onStop} />));
    const btn = screen.getByRole("button", { name: "Stop agents" });
    fireEvent.pointerDown(btn, { button: 0 });
    act(() => vi.advanceTimersByTime(600));
    fireEvent.pointerLeave(btn);
    act(() => vi.advanceTimersByTime(1000));
    expect(onStop).not.toHaveBeenCalled();
  });

  it.each([
    ["Enter", "Enter"],
    ["Space", " "],
  ])("works with %s held, and a short press does nothing", async (_name, key) => {
    vi.useFakeTimers();
    const onStop = vi.fn(stop);
    render(withShortcuts(<StopAgentsButton onStop={onStop} />));
    const btn = screen.getByRole("button", { name: "Stop agents" });
    fireEvent.keyDown(btn, { key });
    act(() => vi.advanceTimersByTime(300));
    fireEvent.keyUp(btn, { key });
    act(() => vi.advanceTimersByTime(1500));
    expect(onStop).not.toHaveBeenCalled();
    fireEvent.keyDown(btn, { key });
    await act(async () => {
      vi.advanceTimersByTime(1000);
    });
    expect(onStop).toHaveBeenCalledTimes(1);
  });

  it("holding Ctrl Shift . anywhere for 1 second stops agents", async () => {
    vi.useFakeTimers();
    const onStop = vi.fn(stop);
    render(withShortcuts(<StopAgentsButton onStop={onStop} />));
    chordDown();
    const btn = screen.getByRole("button", { name: "Stop agents" });
    expect(btn).toHaveFocus();
    expect(btn).toHaveAttribute("data-holding", "true");
    await act(async () => {
      vi.advanceTimersByTime(1000);
    });
    expect(onStop).toHaveBeenCalledTimes(1);
    chordUp();
  });

  it("a short press of the chord only focuses the control and shows its tooltip", async () => {
    vi.useFakeTimers();
    const onStop = vi.fn(stop);
    render(withShortcuts(<StopAgentsButton onStop={onStop} />));
    chordDown();
    act(() => vi.advanceTimersByTime(200));
    chordUp();
    act(() => vi.advanceTimersByTime(2000));
    expect(onStop).not.toHaveBeenCalled();
    const btn = screen.getByRole("button", { name: "Stop agents" });
    expect(btn).toHaveFocus();
    expect(btn).toHaveAttribute("data-holding", "false");
    vi.useRealTimers();
    expect(await screen.findByText("Hold to stop every agent")).toBeInTheDocument();
  });

  it("the chord is listed for the shortcut help", async () => {
    const { ShortcutRegistry } = await import("../../lib/shortcuts");
    const registry = new ShortcutRegistry();
    render(
      <ShortcutProvider registry={registry}>
        <StopAgentsButton onStop={stop} />
      </ShortcutProvider>,
    );
    expect(registry.list().find((s) => s.id === "stop.agents")).toMatchObject({ keys: "mod+shift+.", description: "Stop agents (hold for 1 second)" });
  });

  it("under Reduce Motion the hold stays: no ring, label Keep holding…, fires only after 1 second", async () => {
    const restore = reduceMotion();
    try {
      vi.useFakeTimers();
      const onStop = vi.fn(stop);
      render(withShortcuts(<StopAgentsButton onStop={onStop} />));
      const btn = screen.getByRole("button", { name: "Stop agents" });
      expect(btn.querySelector("[data-ring]")).toBeNull();
      fireEvent.pointerDown(btn, { button: 0 });
      expect(onStop).not.toHaveBeenCalled();
      expect(btn).toHaveTextContent("Keep holding…");
      act(() => vi.advanceTimersByTime(900));
      expect(onStop).not.toHaveBeenCalled();
      await act(async () => {
        vi.advanceTimersByTime(100);
      });
      expect(onStop).toHaveBeenCalledTimes(1);
    } finally {
      restore();
    }
  });

  it("the big KillSwitch keeps the hold under Reduce Motion too (ADR 0003 R6)", async () => {
    const restore = reduceMotion();
    try {
      vi.useFakeTimers();
      const onStop = vi.fn(stop);
      render(<KillSwitch onStop={onStop} />);
      const btn = screen.getByRole("button", { name: "Stop all agents" });
      fireEvent.pointerDown(btn, { button: 0 });
      expect(onStop).not.toHaveBeenCalled();
      expect(btn).toHaveTextContent("Keep holding…");
      await act(async () => {
        vi.advanceTimersByTime(1000);
      });
      expect(onStop).toHaveBeenCalledTimes(1);
    } finally {
      restore();
    }
  });

  it("stopped: a popover says who stopped it, offers Resume, the Stop agents page and the command", async () => {
    const user = userEvent.setup();
    const onResume = vi.fn();
    render(
      withShortcuts(
        <StopAgentsButton
          onStop={stop}
          state="stopped"
          result={{ stopped: 7, ms: 400 }}
          stoppedBy="Stopped by Dana via the console, 2 min ago."
          onResume={onResume}
          stopPageHref="/stop"
        />,
      ),
    );
    await user.click(screen.getByRole("button", { name: /^Stop agents: 7 agents stopped in 0.4 s/ }));
    const pop = await screen.findByRole("dialog", { name: "Agents stopped" });
    expect(pop).toHaveTextContent("Stopped by Dana via the console, 2 min ago.");
    expect(within(pop).getByRole("link", { name: "Open Stop agents page" })).toHaveAttribute("href", "/stop");
    expect(within(pop).getByText("kestiro guard kill --all")).toBeInTheDocument();
    await user.click(within(pop).getByRole("button", { name: "Resume…" }));
    const resume = await screen.findByRole("dialog", { name: "Resume agents?" });
    const confirm = within(resume).getByRole("button", { name: "Resume agents" });
    expect(confirm).toHaveAttribute("aria-disabled", "true");
    await user.type(within(resume).getByLabelText("Reason"), "Incident closed");
    await user.click(confirm);
    expect(onResume).toHaveBeenCalledWith("Incident closed");
  });

  it("a failed stop says so in an alert and stays armed", async () => {
    vi.useFakeTimers();
    const onStop = vi.fn().mockRejectedValue(new Error("offline"));
    render(withShortcuts(<StopAgentsButton onStop={onStop} />));
    fireEvent.keyDown(screen.getByRole("button", { name: "Stop agents" }), { key: "Enter" });
    await act(async () => {
      vi.advanceTimersByTime(1000);
    });
    vi.useRealTimers();
    expect(await screen.findByRole("alert")).toHaveTextContent("The stop did not go through");
    expect(screen.getByRole("button", { name: "Stop agents" })).toHaveAttribute("data-state", "armed");
  });

  it("locked for roles that cannot stop agents: visible, aria-disabled, the hold and the chord do nothing", async () => {
    vi.useFakeTimers();
    const onStop = vi.fn(stop);
    render(withShortcuts(<StopAgentsButton onStop={onStop} locked={{ reason: "Your role cannot stop agents.", grantedBy: "An Owner or Admin can give you this." }} />));
    const btn = screen.getByRole("button", { name: "Stop agents" });
    expect(btn).toHaveAttribute("aria-disabled", "true");
    expect(btn).toHaveAccessibleDescription("Your role cannot stop agents. An Owner or Admin can give you this.");
    fireEvent.pointerDown(btn, { button: 0 });
    fireEvent.keyDown(btn, { key: "Enter" });
    chordDown();
    await act(async () => {
      vi.advanceTimersByTime(2000);
    });
    expect(onStop).not.toHaveBeenCalled();
  });

  it("announces the result politely", async () => {
    vi.useFakeTimers();
    render(withShortcuts(<StopAgentsButton onStop={stop} />));
    fireEvent.keyDown(screen.getByRole("button", { name: "Stop agents" }), { key: " " });
    await act(async () => {
      vi.advanceTimersByTime(1000);
    });
    vi.useRealTimers();
    await waitFor(() => expect(document.querySelector("[aria-live='polite']")).toHaveTextContent("7 agents stopped in 0.4 s"));
  });

  it("the command-menu dialog holds the big control, the command and the page link", async () => {
    render(
      <StopAgentsDialog open onOpenChange={() => {}} stopPage={<a href="/stop">Open Stop agents page</a>}>
        <KillSwitch onStop={stop} size="lg" scopeLabel="agents" />
      </StopAgentsDialog>,
    );
    const dialog = await screen.findByRole("dialog", { name: "Stop every agent?" });
    expect(within(dialog).getByRole("button", { name: "Stop agents" })).toBeInTheDocument();
    expect(within(dialog).getByText("kestiro guard kill --all")).toBeInTheDocument();
    expect(within(dialog).getByRole("link", { name: "Open Stop agents page" })).toBeInTheDocument();
  });
});
