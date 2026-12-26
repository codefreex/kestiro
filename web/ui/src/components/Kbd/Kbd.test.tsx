import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { Kbd, ShortcutKeys } from "./Kbd";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("Kbd and ShortcutKeys", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <Kbd>N</Kbd>
        <ShortcutKeys keys="mod+k" />
        <ShortcutKeys keys="g f" />
      </div>
    ));
  });

  it("reads the shortcut in words", () => {
    render(<ShortcutKeys keys="g f" />);
    expect(screen.getByRole("img", { name: "G then F" })).toBeInTheDocument();
  });
});
