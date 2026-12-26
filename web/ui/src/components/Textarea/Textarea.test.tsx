import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Textarea } from "./Textarea";
import { Field } from "../Field/Field";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("Textarea", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <Field label="Reason" description="Written to the audit log.">
        <Textarea autoGrow />
      </Field>
    ));
  });

  it("accepts multi-line text", async () => {
    const user = userEvent.setup();
    render(<Textarea aria-label="Notes" />);
    const ta = screen.getByRole("textbox", { name: "Notes" });
    await user.type(ta, "one{enter}two");
    expect(ta).toHaveValue("one\ntwo");
  });
});
