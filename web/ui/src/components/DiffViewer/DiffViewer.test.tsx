import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { DiffViewer, parseUnifiedDiff, wordDiff } from "./DiffViewer";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

const ctx = Array.from({ length: 12 }, (_, i) => ` const line${i} = ${i};`).join("\n");
const sampleDiff = `diff --git a/src/refunds.ts b/src/refunds.ts
--- a/src/refunds.ts
+++ b/src/refunds.ts
@@ -10,16 +10,16 @@ export async function refund(id: string) {
 import { db } from "./db";
-  const rows = await db.query("SELECT * FROM orders WHERE id=" + id);
+  const rows = await db.query("SELECT * FROM orders WHERE id=$1", [id]);
${ctx}
   return rows[0];
 }
`;

describe("DiffViewer", () => {
  it("parses a unified diff with line numbers and counts", () => {
    const d = parseUnifiedDiff(sampleDiff);
    expect(d.newPath).toBe("src/refunds.ts");
    expect(d.additions).toBe(1);
    expect(d.deletions).toBe(1);
    const lines = d.hunks[0]!.lines;
    expect(lines[0]).toMatchObject({ kind: "context", oldNumber: 10, newNumber: 10 });
    expect(lines[1]).toMatchObject({ kind: "del", oldNumber: 11 });
    expect(lines[2]).toMatchObject({ kind: "add", newNumber: 11 });
  });

  it("finds the changed words", () => {
    const w = wordDiff('WHERE id=" + id);', "WHERE id=$1\", [id]);");
    expect(w.a[0]).toBe("WHERE id=");
    expect(w.b[1].length).toBeGreaterThan(0);
  });

  it("shows long lines whole, never cut off", () => {
    const long = `const rows = await db.query("${"a, ".repeat(120)}end");`;
    render(<DiffViewer diff={`--- a/x.ts\n+++ b/x.ts\n@@ -1 +1 @@\n-old\n+${long}\n`} />);
    const cell = screen.getAllByText((_, e) => e?.tagName === "CODE" && (e.textContent ?? "").includes("end\");")).at(0)!;
    expect(cell.className).toContain("whitespace-pre-wrap");
    expect(cell.className).not.toMatch(/ellipsis|overflow-hidden|truncate/);
  });

  it("shows a long file name whole, on its own line when the controls leave no room", () => {
    const name = "services/webshop/internal/orders/migrations/0007_repository_threads_and_pull_requests.sql";
    render(<DiffViewer diff={sampleDiff} path={name} />);
    const shown = screen.getByText(name);
    expect(shown).toHaveClass("break-all", "min-w-[min(100%,16rem)]");
    expect(shown).not.toHaveClass("truncate");
    expect(shown.parentElement).toHaveClass("flex-wrap");
  });

  it("is accessible in both themes, unified and split", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <DiffViewer diff={sampleDiff} position={{ index: 1, total: 2 }} />
        <DiffViewer diff={sampleDiff} defaultLayout="split" />
      </div>
    ));
  });

  it("switches layout, folds unchanged runs and collapses when viewed", async () => {
    const user = userEvent.setup();
    render(<DiffViewer diff={sampleDiff} />);
    expect(screen.getByText(/Removed line 11/)).toBeInTheDocument();
    const fold = screen.getByRole("button", { name: /Show \d+ unchanged lines/ });
    await user.click(fold);
    expect(screen.queryByRole("button", { name: /unchanged lines/ })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Split" }));
    expect(screen.getByRole("button", { name: "Split" })).toHaveAttribute("aria-pressed", "true");
    await user.click(screen.getByLabelText("Viewed"));
    expect(screen.queryByText(/Removed line 11/)).not.toBeInTheDocument();
  });
});
