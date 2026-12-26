import { describe, expect, it } from "vitest";
import { configure, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { RecoveryPreview } from "../src/api";
import { expectNoAxeViolations, renderApp } from "./render";
import { fakeApi } from "./server";
import { page } from "./fixtures";
import { previewFixture, protectRoutes, recoveryFixture, recoverySessionsFixture } from "./protect.fixtures";
import { totalsLine } from "../src/features/recovery/RecoveryDetail";
import { undecidedLeft } from "../src/features/recovery/RecoveryParts";

// Recovery with everything a large incident brings: tables that come back as a whole, very many rows,
// rows that need a decision first, and several databases and stores.

configure({ asyncUtilTimeout: 5000 });

const large: RecoveryPreview = {
  ...previewFixture,
  totals: { restore: 120000, merge: 0, conflict: 0, delete: 0, void: 0, reinsert: 0, keep: 1, tables: 2 },
  undecided: 2,
  money_tasks_total: 512,
  tables: [
    {
      seq: 1,
      source: "shop-db",
      table: "coupons",
      action: "restore_table",
      title: "Bring the table back",
      cause: "dropped",
      statement: "DROP TABLE coupons",
      at: "2026-12-20T09:40:00Z",
      steps: ["Create the table again with its indexes and rules", "Put 41 rows back"],
      rows_back: 41,
      note: "The agent dropped this table. It comes back as it was.",
    },
    {
      seq: 2,
      source: "shop-db",
      table: "prices",
      action: "alter_back",
      title: "Change the table back",
      cause: "altered",
      at: "2026-12-20T09:41:00Z",
      steps: ["Add the column vat again"],
      kept: ["The column currency, added by a person later"],
      rows_back: 0,
      note: "People changed rows of this table after the agent.",
      needs_choice: true,
      can_go_back: true,
    },
  ],
  groups: [
    {
      source: "shop-db",
      table: "orders",
      action: "restore",
      rows: 120000,
      fields: [{ field: "status", rows: 120000 }],
      note: "Fields go back to their value before the agent ran.",
      sample: [{ seq: 0, action: "restore", source: "shop-db", table: "orders", pk: { id: 1 }, fields_restored: ["status"], current: { status: "void" }, target: { status: "paid" } }],
    },
  ],
  notes: [{ source: "webshop", text: "The store webshop did not answer, so its changes are not in this preview." }],
  operations: [
    { seq: 3, action: "keep", source: "webshop", table: "products", pk: { id: 12 }, note: "A customer bought this product since. It cannot be removed.", needs_choice: true },
    { seq: 4, action: "keep", source: "shop-db", table: "orders", pk: { id: 5 }, note: "Paid after the agent created it.", can_go_back: true },
  ],
};

const draft = (over = {}) => protectRoutes({ "GET recoveries/rec_1/preview": large, "POST recoveries/rec_1/apply": { body: { ...recoveryFixture, status: "applying" } }, ...over });

describe("recovery of tables, many rows and several places", () => {
  it("lists tables that come back, rows handled together, and what could not be read", async () => {
    fakeApi(draft());
    renderApp("/recovery/rec_1");
    expect(await screen.findByRole("heading", { level: 2, name: "2 tables to change back · 120,000 to put back · 1 left as it is" })).toBeInTheDocument();
    const tables = screen.getByRole("list", { name: "Tables" });
    expect(tables).toHaveTextContent("41 rows come back");
    expect(within(tables).getByRole("list", { name: "What happens to coupons" })).toHaveTextContent("Create the table again");
    expect(within(tables).getByRole("list", { name: "What stays in prices" })).toHaveTextContent("added by a person later");
    expect(within(tables).getByText(/What the agent ran/)).toBeInTheDocument();
    const groups = screen.getByRole("list", { name: "Rows handled together" });
    expect(groups).toHaveTextContent("120,000 rows");
    expect(groups).toHaveTextContent("Fields: status (120,000)");
    await userEvent.click(within(groups).getByText("Show 1 of these 120,000 rows"));
    expect(within(groups).getByRole("list", { name: "Some rows of orders" })).toHaveTextContent("paid");
    expect(screen.getByRole("region", { name: "Good to know before you apply" })).toHaveTextContent("webshop: The store webshop did not answer");
    expect(screen.getByText(/Showing the first 1 of 512/)).toBeInTheDocument();
  });

  it("asks for a decision on what blocks the recovery before it can be applied", async () => {
    const api = fakeApi(draft());
    renderApp("/recovery/rec_1");
    expect(await screen.findByRole("region", { name: "2 items need your decision first" })).toHaveTextContent("2 left.");
    const apply = screen.getByRole("button", { name: "Approve and apply" });
    expect(apply).toHaveAttribute("aria-disabled", "true");
    await userEvent.click(apply);
    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(apply).toHaveAccessibleDescription("2 items need your decision first.");
    // Nothing is chosen until the person chooses.
    const product = screen.getByRole("radiogroup", { name: "What to do with products id 12" });
    expect(within(product).getAllByRole("radio")).toHaveLength(1);
    expect(within(product).getByRole("radio")).not.toBeChecked();
    await userEvent.click(within(screen.getByRole("radiogroup", { name: "What to do with prices" })).getByRole("radio", { name: /Original: put the whole saved table back/ }));
    expect(apply).toHaveAttribute("aria-disabled", "true");
    await userEvent.click(within(product).getByRole("radio", { name: "Skip: leave it as it is" }));
    expect(apply).not.toHaveAttribute("aria-disabled", "true");
    // A choice that is not required goes along too.
    await userEvent.click(within(screen.getByRole("radiogroup", { name: "What to do with orders id 5" })).getByRole("radio", { name: /Original: remove it anyway/ }));
    await userEvent.click(apply);
    await userEvent.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Approve and apply" }));
    await waitFor(() =>
      expect(api.calls.find((c) => c.path === "recoveries/rec_1/apply")?.body).toEqual({
        plan_hash: large.plan_hash,
        conflict_choices: [
          { seq: 2, field: "", keep: "original" },
          { seq: 3, field: "", keep: "current" },
          { seq: 4, field: "", keep: "original" },
        ],
      }),
    );
  });

  it("leaves everything that cannot be put back as it is with one choice", async () => {
    const api = fakeApi(draft());
    renderApp("/recovery/rec_1");
    await userEvent.click(await screen.findByRole("checkbox", { name: /Leave everything that cannot be put back as it is/ }));
    await userEvent.click(screen.getByRole("button", { name: "Approve and apply" }));
    const dialog = await screen.findByRole("alertdialog");
    expect(dialog).toHaveTextContent("Everything that cannot be put back stays as it is.");
    await userEvent.click(within(dialog).getByRole("button", { name: "Approve and apply" }));
    await waitFor(() => expect(api.calls.find((c) => c.path === "recoveries/rec_1/apply")?.body).toEqual({ plan_hash: large.plan_hash, leave_blocked: true }));
  });

  it("says that the data is read once more, and why nothing was applied when it changed", async () => {
    let status = "draft";
    const answers = ["building", "building", "draft"];
    fakeApi(
      draft({
        "GET recoveries/rec_1": () => {
          if (status === "building") status = answers.shift() ?? "draft";
          return { body: { ...recoveryFixture, status, failure_reasons: status === "draft" && answers.length === 0 ? ["The data changed since you reviewed the plan."] : undefined } };
        },
        "POST recoveries/rec_1/apply": () => {
          status = "building";
          return { status: 202, body: { ...recoveryFixture, status } };
        },
      }),
    );
    renderApp("/recovery/rec_1");
    await userEvent.click(await screen.findByRole("checkbox", { name: /Leave everything that cannot be put back as it is/ }));
    await userEvent.click(screen.getByRole("button", { name: "Approve and apply" }));
    await userEvent.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Approve and apply" }));
    expect(await screen.findByText("Reading the data once more")).toBeInTheDocument();
    expect(await screen.findByText("The data changed since you reviewed the plan.", {}, { timeout: 9000 })).toBeInTheDocument();
    expect(screen.queryByText("Applying the recovery")).toBeNull();
  }, 20000);

  it("continues a recovery that stopped partway, or undoes the finished part", async () => {
    const stopped = { ...recoveryFixture, status: "failed", failure_reasons: ["The store webshop stopped answering."], recovered_in: ["shop-db"], can_continue: true };
    const api = fakeApi(protectRoutes({ "GET recoveries/rec_1": { body: stopped }, "POST recoveries/rec_1/continue": { body: { ...recoveryFixture, status: "applying" } } }));
    renderApp("/recovery/rec_1");
    expect(await screen.findByText("This recovery stopped partway")).toBeInTheDocument();
    expect(screen.getByText(/Finished in: shop-db\./)).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Undo this recovery" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Continue" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST" && c.path === "recoveries/rec_1/continue")).toBe(true));
  });

  it("says how each source records changes and when old history is removed", async () => {
    fakeApi(
      protectRoutes({
        "GET recovery/sessions": page([{ ...recoverySessionsFixture[0]!, recovered: true, recovery_id: undefined }]),
        "GET recovery/sources": {
          items: [
            { id: "src_9", kind: "mariadb", name: "crm", status: "capturing", checks: [], retention_days: 30, method: "A trigger on each table", method_note: "Nothing is missed even while Kestiro is not running.", cleaned_at: "2026-12-20T02:00:00Z", next_cleanup_at: "2026-12-21T02:00:00Z" },
          ],
        },
      }),
    );
    renderApp("/recovery");
    const sources = await screen.findByRole("list", { name: "Change history sources" });
    expect(sources).toHaveTextContent("MariaDB");
    expect(sources).toHaveTextContent("Recorded by: A trigger on each table. Nothing is missed even while Kestiro is not running.");
    expect(sources).toHaveTextContent(/Old history last removed .*, next /);
    expect(await screen.findByText("Already recovered")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Preview undo" })).toBeNull();
  });

  it("counts what is left to decide", () => {
    expect(undecidedLeft(large, {})).toBe(2);
    expect(undecidedLeft(large, { "2:": { seq: 2, field: "", keep: "current", decides: true }, "4:": { seq: 4, field: "", keep: "original" } })).toBe(1);
    expect(totalsLine({ restore: 0, merge: 0, conflict: 0, delete: 0, void: 0, reinsert: 0, tables: 1, keep: 2 })).toBe("1 table to change back · 2 left as they are");
  });

  it("is accessible in both themes", async () => {
    for (const theme of ["dark", "light"] as const) {
      fakeApi(draft());
      const r = renderApp("/recovery/rec_1", theme);
      await screen.findByRole("list", { name: "Tables" });
      await expectNoAxeViolations();
      r.unmount();
    }
  });

  it("offers the rest of a session that went on after it was recovered", async () => {
    const [first, second] = recoverySessionsFixture;
    const api = fakeApi(
      protectRoutes({
        "GET recovery/sessions": page([{ ...first!, recovery_id: "rec_1", recovered: true, new_changes: 3 }, { ...second!, recovered: true }]),
        "POST recoveries": { status: 202, body: { ...recoveryFixture, id: "rec_2" } },
      }),
    );
    renderApp("/recovery");
    expect(await screen.findByText("3 changes since, not recovered yet")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open its recovery" })).toBeInTheDocument();
    expect(screen.getByText("Already recovered")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Preview undo" })).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Preview undo of the rest" }));
    await waitFor(() => expect(api.calls.find((c) => c.method === "POST" && c.path === "recoveries")?.body).toEqual({ session_ids: [first!.session_id] }));
  });

  it("says why a recovery that still stands was not undone", async () => {
    fakeApi(draft({ "GET recoveries/rec_1": { body: { ...recoveryFixture, status: "verified", failure_reasons: ["This recovery was not undone and still stands.", "shop-db: a later recovery has to be undone first"] } } }));
    renderApp("/recovery/rec_1");
    expect(await screen.findByText(/still stands\. shop-db: a later recovery has to be undone first/)).toBeInTheDocument();
    expect(screen.getByText("Not undone")).toBeInTheDocument();
  });
});
