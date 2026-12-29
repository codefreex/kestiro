import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Search } from "lucide-react";
import { Input } from "./Input";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("Input", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <Input aria-label="Search findings" leading={<Search />} placeholder="Search" />
        <Input aria-label="Token" mono size="lg" invalid defaultValue="abc" />
        <Input aria-label="Disabled" disabled defaultValue="read only" size="sm" />
      </div>
    ));
  });

  it("takes typing and marks invalid state", async () => {
    const user = userEvent.setup();
    render(<Input aria-label="Name" invalid />);
    const input = screen.getByRole("textbox", { name: "Name" });
    await user.type(input, "acme");
    expect(input).toHaveValue("acme");
    expect(input).toHaveAttribute("aria-invalid", "true");
  });

  it("keeps saved passwords of the browser out of a field for a token", () => {
    render(
      <>
        <Input aria-label="Token" type="password" autoComplete="off" />
        <Input aria-label="Password" type="password" autoComplete="current-password" />
        <Input aria-label="Name" autoComplete="off" />
      </>,
    );
    expect(screen.getByLabelText("Token")).toHaveAttribute("autocomplete", "new-password");
    expect(screen.getByLabelText("Password")).toHaveAttribute("autocomplete", "current-password");
    expect(screen.getByLabelText("Name")).toHaveAttribute("autocomplete", "off");
  });
});
