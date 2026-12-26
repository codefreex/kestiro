import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { Avatar, initials } from "./Avatar";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("Avatar", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <Avatar name="Priya Shah" />
        <Avatar name="billing-bot" kind="agent" size={32} />
      </div>
    ));
  });

  it("shows initials and names itself", () => {
    expect(initials("Priya Shah")).toBe("PS");
    expect(initials("billing-bot")).toBe("BB");
    render(<Avatar name="Priya Shah" />);
    expect(screen.getByRole("img", { name: "Priya Shah" })).toHaveTextContent("PS");
  });
});
