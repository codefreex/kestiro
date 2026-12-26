import { afterEach, describe, expect, it, vi } from "vitest";
import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ApprovalCard, type ApprovalCardProps } from "./ApprovalCard";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

const base = (over: Partial<ApprovalCardProps> = {}): ApprovalCardProps => ({
  action: "Refund $820.00 to order #88231",
  requestedBy: "billing-bot · session 4c1e",
  mode: "Ask first",
  tool: 'stripe.create_refund(amount=82000, order="88231")',
  reason: "Rule refunds-large: refunds over $50 need Finance",
  undo: "Not reversible once sent. Card refunds cannot be recalled.",
  expiresAt: Date.now() + 15 * 60_000,
  approveLabel: "Approve refund",
  onApprove: vi.fn(),
  onDeny: vi.fn(),
  approvals: { current: 1, required: 2, who: "Finance" },
  ...over,
});

describe("ApprovalCard", () => {
  afterEach(() => vi.useRealTimers());

  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => <ApprovalCard {...base()} onViewSession={() => {}} />);
  });

  it("shows what, to what, who asked, how to undo and the auto-deny time", () => {
    render(<ApprovalCard {...base()} />);
    expect(screen.getByRole("heading", { name: "Refund $820.00 to order #88231" })).toBeInTheDocument();
    expect(screen.getByText(/billing-bot/)).toBeInTheDocument();
    expect(screen.getByText(/cannot be recalled/)).toBeInTheDocument();
    expect(screen.getByText(/Denied automatically in 15 minutes/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Approve refund" })).toBeInTheDocument();
    expect(screen.getByText(/1 of 2 approvals/)).toBeInTheDocument();
  });

  it("approves and denies", async () => {
    const user = userEvent.setup();
    // No one has approved yet; after this approval one more is needed.
    const p = base({ approvals: { current: 0, required: 2, who: "Finance" } });
    const { unmount } = render(<ApprovalCard {...p} />);
    await user.click(screen.getByRole("button", { name: "Approve refund" }));
    expect(p.onApprove).toHaveBeenCalled();
    expect(screen.getByText(/Waiting for another approver/)).toBeInTheDocument();
    unmount();
    const q = base();
    render(<ApprovalCard {...q} />);
    await user.click(screen.getByRole("button", { name: "Deny" }));
    expect(q.onDeny).toHaveBeenCalled();
  });

  it("denies itself when the timer runs out", () => {
    vi.useFakeTimers();
    const onExpire = vi.fn();
    render(<ApprovalCard {...base({ expiresAt: Date.now() + 3000, onExpire })} />);
    act(() => vi.advanceTimersByTime(4000));
    expect(onExpire).toHaveBeenCalledTimes(1);
    expect(screen.getByText(/Nobody decided in time/)).toBeInTheDocument();
  });

  it("says when the agent asks at its own computer instead", () => {
    vi.useFakeTimers();
    render(<ApprovalCard {...base({ expiresAt: Date.now() + 40_000, onTimeout: "computer" })} />);
    expect(screen.getByText("The agent asks at its computer in 40 seconds")).toBeInTheDocument();
    expect(screen.queryByText(/Denied/)).toBeNull();
    act(() => vi.advanceTimersByTime(41_000));
    expect(screen.getByText("Asked at the computer")).toBeInTheDocument();
    expect(screen.getByText(/Nobody answered here in time, so the agent asks at its computer/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Approve refund" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Approve refund" })).not.toBeInTheDocument();
  });

  it("asks for a typed reason when approving outside policy", async () => {
    const user = userEvent.setup();
    const p = base({ requireReason: true });
    render(<ApprovalCard {...p} />);
    const approve = screen.getByRole("button", { name: "Approve refund" });
    expect(approve).toHaveAttribute("aria-disabled", "true");
    await user.type(screen.getByLabelText("Reason for approving"), "Customer escalation, CFO agreed");
    await user.click(approve);
    expect(p.onApprove).toHaveBeenCalledWith("Customer escalation, CFO agreed");
  });
});
