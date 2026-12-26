import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { StatusPill, type Status } from "./StatusPill";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

const all: Status[] = ["live", "running", "waiting", "failed", "stopped", "done", "idle"];

describe("StatusPill", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        {all.map((s) => (
          <StatusPill key={s} status={s} />
        ))}
        <StatusPill status="done" outlined>
          2 verified · PR #41
        </StatusPill>
      </div>
    ));
  });

  it("says the status in words", () => {
    render(<StatusPill status="waiting" />);
    expect(screen.getByText("Needs approval")).toBeInTheDocument();
  });
});
