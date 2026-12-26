import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { Field, Label } from "./Field";
import { Input } from "../Input/Input";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("Field and Label", () => {
  it("is accessible in both themes, with and without an error", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <Field label="Workspace name" description="Shown to everyone in the workspace.">
          <Input defaultValue="acme" />
        </Field>
        <Field label="Repository URL" error="Use the HTTPS address, for example https://github.com/acme/api." required>
          <Input defaultValue="git@github" />
        </Field>
        <Label htmlFor="x" optional>
          Notes
        </Label>
        <input id="x" />
      </div>
    ));
  });

  it("wires the label, help text and error to the control", () => {
    render(
      <Field label="Repository URL" description="HTTPS only." error="That is not a URL." required>
        <Input />
      </Field>,
    );
    const input = screen.getByLabelText("Repository URL");
    expect(input).toHaveAttribute("aria-invalid", "true");
    expect(input).toHaveAttribute("aria-required", "true");
    expect(input).toHaveAccessibleDescription("HTTPS only. That is not a URL.");
    expect(screen.getByRole("alert")).toHaveTextContent("That is not a URL.");
  });
});
