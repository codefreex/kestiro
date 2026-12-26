import { afterEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { KillSwitch } from "./KillSwitch";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

const stop = () => ({ stopped: 7, ms: 400 });

describe("KillSwitch", () => {
  afterEach(() => vi.useRealTimers());

  it("is accessible in both themes, armed and stopped", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <KillSwitch onStop={stop} />
        <KillSwitch onStop={stop} state="stopped" result={{ stopped: 7, ms: 400 }} onResume={() => {}} />
      </div>
    ));
  });

  it("does nothing on a short press; stops after a 1 second hold and says what stopped", async () => {
    vi.useFakeTimers();
    const onStop = vi.fn(stop);
    render(<KillSwitch onStop={onStop} />);
    const btn = screen.getByRole("button", { name: "Stop all agents" });
    fireEvent.pointerDown(btn, { button: 0 });
    act(() => vi.advanceTimersByTime(500));
    fireEvent.pointerUp(btn);
    act(() => vi.advanceTimersByTime(1000));
    expect(onStop).not.toHaveBeenCalled();

    fireEvent.pointerDown(btn, { button: 0 });
    await act(async () => {
      vi.advanceTimersByTime(1000);
    });
    expect(onStop).toHaveBeenCalledTimes(1);
    vi.useRealTimers();
    expect(await screen.findByRole("status")).toHaveTextContent("7 agents stopped in 0.4 s");
  });

  it("works with Enter held", async () => {
    vi.useFakeTimers();
    const onStop = vi.fn(stop);
    render(<KillSwitch onStop={onStop} />);
    const btn = screen.getByRole("button", { name: /^Stop/ });
    fireEvent.keyDown(btn, { key: "Enter" });
    await act(async () => {
      vi.advanceTimersByTime(1000);
    });
    expect(onStop).toHaveBeenCalledTimes(1);
  });

  it("typed confirmation asks for STOP", async () => {
    const user = userEvent.setup();
    const onStop = vi.fn(stop);
    render(<KillSwitch onStop={onStop} confirm="typed" scopeLabel="billing-bot" />);
    fireEvent.pointerDown(screen.getByRole("button", { name: "Stop billing-bot" }), { button: 0 });
    const input = await screen.findByLabelText(/to confirm/);
    await user.type(input, "STOP");
    await user.click(screen.getByRole("button", { name: "Stop billing-bot" }));
    await waitFor(() => expect(onStop).toHaveBeenCalled());
  });

  it("resuming needs a typed reason", async () => {
    const user = userEvent.setup();
    const onResume = vi.fn();
    render(<KillSwitch onStop={stop} state="stopped" result={{ stopped: 2, ms: 300 }} onResume={onResume} />);
    await user.click(screen.getByRole("button", { name: "Resume" }));
    const resume = await screen.findByRole("button", { name: "Resume agents" });
    expect(resume).toHaveAttribute("aria-disabled", "true");
    await user.type(screen.getByLabelText("Reason"), "Incident closed");
    await user.click(resume);
    expect(onResume).toHaveBeenCalledWith("Incident closed");
  });

  it("keeps the dialog open and says why when resuming fails", async () => {
    const user = userEvent.setup();
    const onResume = vi.fn().mockRejectedValueOnce(new Error("You do not have permission to resume agents.")).mockResolvedValueOnce(undefined);
    render(<KillSwitch onStop={stop} state="stopped" result={{ stopped: 2, ms: 300 }} onResume={onResume} />);
    await user.click(screen.getByRole("button", { name: "Resume" }));
    await user.type(await screen.findByLabelText("Reason"), "Incident closed");
    await user.click(screen.getByRole("button", { name: "Resume agents" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Agents were not resumed. You do not have permission to resume agents.");
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    expect(screen.getByLabelText("Reason")).toHaveValue("Incident closed");
    expect(screen.getByRole("button", { name: "Resume agents" })).not.toHaveAttribute("aria-busy", "true");

    // Trying again clears the message and closes on success.
    await user.click(screen.getByRole("button", { name: "Resume agents" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(onResume).toHaveBeenCalledTimes(2);
  });

  it("says so when a resume is cancelled without a message", async () => {
    const user = userEvent.setup();
    const onResume = vi.fn().mockRejectedValue(undefined);
    render(<KillSwitch onStop={stop} state="stopped" result={{ stopped: 2, ms: 300 }} onResume={onResume} />);
    await user.click(screen.getByRole("button", { name: "Resume" }));
    await user.type(await screen.findByLabelText("Reason"), "Policy fixed");
    await user.click(screen.getByRole("button", { name: "Resume agents" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Agents were not resumed. Try again.");
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });
});
