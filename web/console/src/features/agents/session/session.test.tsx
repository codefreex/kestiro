import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import type { GuardCall } from "../../../api";
import { ActivityLog, activityLine } from "./ActivityLog";
import { safeJson } from "./JsonView";
import { waterfallBars } from "./bars";

const call = (over: Partial<GuardCall>): GuardCall => ({
  seq: 1,
  ts: "2026-12-25T10:00:00.000Z",
  tool: "bash",
  decision: "allowed",
  latency_ms: 10,
  prev_hash: "a",
  hash: "b",
  ...over,
});

describe("session surfaces", () => {
  it("places overlapping and sequential bars from recorded times", () => {
    const bars = waterfallBars([
      call({ seq: 1, ts: "2026-12-25T10:00:00.000Z", latency_ms: 100 }),
      call({ seq: 2, ts: "2026-12-25T10:00:00.050Z", latency_ms: 20 }),
      call({ seq: 3, ts: "2026-12-25T10:00:00.200Z", latency_ms: 10 }),
    ]);
    expect(bars[0]!.left).toBe(0);
    expect(bars[1]!.left).toBeGreaterThan(0);
    expect(bars[0]!.slowest).toBe(true);
    expect(bars[2]!.left).toBeGreaterThan(bars[1]!.left);
  });

  it("never prints a secret field", () => {
    expect(safeJson({ command: "ls", api_key: "abcd", nested: { password: "x" } })).toEqual({
      command: "ls",
      api_key: "[removed]",
      nested: { password: "[removed]" },
    });
  });

  it("writes activity in plain words", () => {
    render(
      <MemoryRouter>
        <ActivityLog calls={[call({ decision: "waiting", approval_id: "ap1", tool: "write" })]} />
      </MemoryRouter>,
    );
    expect(screen.getByText(activityLine(call({ decision: "waiting", tool: "write" })))).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open the approval" })).toHaveAttribute("href", "/approvals/ap1");
  });
});
