import { describe, expect, it, vi } from "vitest";
import { configure, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderApp } from "./render";
import { fakeApi } from "./server";
import { page } from "./fixtures";
import { previewFixture, protectRoutes, recoveryFixture } from "./protect.fixtures";
import { sound } from "../src/lib/sound";
import { formatMoney, totalsLine } from "../src/features/recovery/RecoveryDetail";

// Pages are lazy chunks; the first render of a file can take over a second when every file runs at once.
configure({ asyncUtilTimeout: 5000 });

describe("recovery", () => {
  it("lists recoveries, agent sessions by agent, and the change history sources with their fixes", async () => {
    fakeApi(protectRoutes());
    renderApp("/recovery");
    expect(await screen.findByRole("heading", { level: 1, name: "Recovery" })).toBeInTheDocument();
    const recoveries = await screen.findByRole("list", { name: "Recoveries" });
    expect(recoveries).toHaveTextContent("Recovery of 1 session");
    expect(recoveries).toHaveTextContent("Preview ready");
    expect(recoveries).toHaveTextContent("312 to put back · 9 rows with human edits kept · 1 conflict");
    const agent = await screen.findByRole("region", { name: "Sessions of billing-bot" });
    expect(within(agent).getAllByRole("button", { name: "Preview undo" })).toHaveLength(2);
    expect(within(agent).getByRole("button", { name: "Preview undo of all 2 sessions" })).toBeInTheDocument();
    expect(agent).toHaveTextContent("321 changes");
    const sources = await screen.findByRole("list", { name: "Change history sources" });
    expect(sources).toHaveTextContent("shop-db");
    expect(sources).toHaveTextContent("Not ready");
    expect(sources).toHaveTextContent("Undo window 30 days");
    expect(within(sources).getByText("kestiro recover connect postgres --fix")).toBeInTheDocument();
  });

  it("builds a preview from one session and opens it", async () => {
    const api = fakeApi(protectRoutes({ "POST recoveries": { body: recoveryFixture } }));
    renderApp("/recovery");
    const agent = await screen.findByRole("region", { name: "Sessions of billing-bot" });
    await userEvent.click(within(agent).getAllByRole("button", { name: "Preview undo" })[0]!);
    await waitFor(() => expect(api.calls.find((c) => c.method === "POST" && c.path === "recoveries")?.body).toEqual({ session_ids: ["ses_91"] }));
    expect(await screen.findByRole("heading", { level: 1, name: "Recovery of 1 agent session" })).toBeInTheDocument();
  });

  it("shows empty states that say what fills the page, with an icon and no picture", async () => {
    fakeApi(protectRoutes({ "GET recoveries": page([]), "GET recovery/sessions": page([]), "GET recovery/sources": { items: [] } }));
    const { container } = renderApp("/recovery");
    expect(await screen.findByRole("heading", { name: "No recoveries yet" })).toBeInTheDocument();
    expect(container.querySelector("main img")).toBeNull();
    expect(await screen.findByRole("heading", { name: "No agent changes recorded" })).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "No source records change history yet" })).toBeInTheDocument();
  });

  it("shows the preview: what changes, human edits kept, conflicts side by side, and the money", async () => {
    fakeApi(protectRoutes());
    renderApp("/recovery/rec_1");
    expect(await screen.findByRole("heading", { level: 2, name: "312 to put back · 9 rows with human edits kept · 1 conflict" })).toBeInTheDocument();
    const impact = screen.getByRole("list", { name: "Impact" });
    expect(impact).toHaveTextContent("322");
    expect(impact).toHaveTextContent("41");
    expect(impact).toHaveTextContent("$1,240.00");
    expect(impact).toHaveTextContent("to refund");
    expect(screen.getByRole("list", { name: "Money to handle by hand" })).toHaveTextContent("$820.00 · order 88231 · Card refund already sent; recall it in Stripe.");
    const rows = screen.getByRole("list", { name: "Rows" });
    expect(rows).toHaveTextContent("orders");
    expect(rows).toHaveTextContent("refunded");
    expect(rows).toHaveTextContent("Human edits kept: email");
    expect(rows).toHaveTextContent("Before the agent");
    expect(rows).toHaveTextContent("1 Old Road");
    expect(rows).toHaveTextContent("Then Support desk changed it to");
    expect(rows).toHaveTextContent("9 New Street");
  });

  it("filters the preview by kind of change", async () => {
    const api = fakeApi(protectRoutes());
    renderApp("/recovery/rec_1");
    await screen.findByRole("list", { name: "Rows" });
    await userEvent.click(screen.getByRole("tab", { name: /Conflicts/ }));
    await waitFor(() => expect(api.calls.some((c) => c.path === "recoveries/rec_1/preview" && c.query.get("action") === "conflict")).toBe(true));
  });

  it("applies with the plan hash and the person's conflict choices, after a confirm", async () => {
    const api = fakeApi(protectRoutes({ "POST recoveries/rec_1/apply": { body: { ...recoveryFixture, status: "applying" } } }));
    renderApp("/recovery/rec_1");
    await screen.findByRole("list", { name: "Rows" });
    await userEvent.click(screen.getByRole("radio", { name: /Go back to before the agent/ }));
    await userEvent.click(screen.getByRole("button", { name: "Approve and apply" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Apply this recovery?" });
    expect(dialog).toHaveTextContent("Your choices for 1 conflict are used.");
    expect(dialog).toHaveTextContent("You can undo the recovery itself afterwards.");
    await userEvent.click(within(dialog).getByRole("button", { name: "Approve and apply" }));
    await waitFor(() =>
      expect(api.calls.find((c) => c.path === "recoveries/rec_1/apply")?.body).toEqual({
        plan_hash: previewFixture.plan_hash,
        conflict_choices: [{ seq: 3, field: "address", keep: "original" }],
      }),
    );
  });

  it("checks an applied recovery, plays the completion sound when it passes, and undoes it with a reason", async () => {
    const api = fakeApi(
      protectRoutes({
        "GET recoveries/rec_1": { body: { ...recoveryFixture, status: "applied", applied_at: "2026-12-20T10:05:00Z" } },
        "POST recoveries/rec_1/verify": { result: "passed", checked_at: "2026-12-20T10:06:00Z", checks: [{ name: "Rows match the preview", ok: true }, { name: "Human edits kept", ok: true }] },
        "POST recoveries/rec_1/undo": { body: { ...recoveryFixture, status: "undoing" } },
      }),
    );
    sound.setEnabled(true);
    sound.unlock();
    const play = vi.spyOn(sound, "play");
    renderApp("/recovery/rec_1");
    await userEvent.click(await screen.findByRole("button", { name: "Check the result" }));
    const result = await screen.findByRole("region", { name: "The result matches the preview" });
    expect(within(result).getByRole("list", { name: "Checks" })).toHaveTextContent("Rows match the preview");
    expect(play).toHaveBeenCalledWith("mission-complete", expect.stringContaining("rec_1"));
    await userEvent.click(screen.getByRole("button", { name: "Undo this recovery" }));
    const dialog = await screen.findByRole("dialog", { name: "Undo this recovery?" });
    await userEvent.type(within(dialog).getByRole("textbox"), "Wrong orders restored");
    await userEvent.click(within(dialog).getByRole("button", { name: "Undo this recovery" }));
    await waitFor(() => expect(api.calls.find((c) => c.path === "recoveries/rec_1/undo")?.body).toEqual({ reason: "Wrong orders restored" }));
  });

  it("says when a recovery waits for approval or failed", async () => {
    fakeApi(protectRoutes({ "GET recoveries/rec_1": { body: { ...recoveryFixture, status: "waiting_for_approval", approval_id: "apr_7" } } }));
    let r = renderApp("/recovery/rec_1");
    expect(await screen.findByRole("link", { name: "Open the approval" })).toHaveAttribute("href", "/approvals/apr_7");
    r.unmount();
    fakeApi(protectRoutes({ "GET recoveries/rec_1": { body: { ...recoveryFixture, status: "failed", failure_reasons: ["The orders table changed shape."] } } }));
    r = renderApp("/recovery/rec_1");
    expect(await screen.findByText("The orders table changed shape.")).toBeInTheDocument();
  });

  it("formats totals and money in plain words", () => {
    expect(totalsLine({ restore: 0, merge: 0, conflict: 0, delete: 0, void: 0, reinsert: 0 })).toBe("Nothing to change");
    expect(totalsLine({ restore: 2, merge: 1, conflict: 2, delete: 1, void: 0, reinsert: 0 })).toBe("3 to put back · 1 row with human edits kept · 2 conflicts");
    expect(formatMoney({ amount_minor: 82000, currency: "EUR" })).toBe("€820.00");
  });

  it("is accessible in both themes (home and preview)", async () => {
    for (const theme of ["dark", "light"] as const) {
      fakeApi(protectRoutes());
      let r = renderApp("/recovery", theme);
      await screen.findByRole("list", { name: "Change history sources" });
      await screen.findByRole("region", { name: "Sessions of billing-bot" });
      await expectNoAxeViolations();
      r.unmount();
      fakeApi(protectRoutes());
      r = renderApp("/recovery/rec_1", theme);
      await screen.findByRole("list", { name: "Rows" });
      await expectNoAxeViolations();
      r.unmount();
    }
  });
});
