import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { ShieldCheck } from "lucide-react";
import { EmptyState } from "./EmptyState";
import { Button } from "../Button/Button";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("EmptyState", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <EmptyState
        icon={<ShieldCheck />}
        title="No findings yet"
        description="Run a scan to find flaws in this repository."
        action={<Button variant="primary">Scan payments-api</Button>}
        secondaryAction={<Button variant="ghost">Connect a repository</Button>}
        command="kestiro scan ."
      />
    ));
  });

  it("shows the CLI equivalent with a copy button", () => {
    render(<EmptyState title="No findings yet" command="kestiro scan ." />);
    expect(screen.getByRole("heading", { name: "No findings yet" })).toBeInTheDocument();
    expect(screen.getByText("kestiro scan .")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy: kestiro scan ." })).toBeInTheDocument();
  });
});
