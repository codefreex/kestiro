import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { CodeBlock } from "./CodeBlock";
import { tokenize } from "./highlight";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

describe("CodeBlock", () => {
  it("is accessible in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <CodeBlock code={"kestiro scan .\nkestiro fix --open-pr"} language="shell" lineNumbers />
        <CodeBlock code="kestiro guard enable" language="shell" compact />
      </div>
    ));
  });

  it("copies the code", async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText } });
    render(<CodeBlock code="kestiro scan ." label="Scan" />);
    await user.click(screen.getByRole("button", { name: "Copy Scan" }));
    expect(writeText).toHaveBeenCalledWith("kestiro scan .");
    await waitFor(() => expect(screen.getByRole("button", { name: "Copied" })).toBeInTheDocument());
  });

  // C23: the Threads empty state cut `kestiro ask "find auth bugs an…` on a phone.
  it("a one-line command wraps instead of being cut off", () => {
    const cmd = 'kestiro ask "find auth bugs and reproduce them"';
    render(<CodeBlock code={cmd} language="shell" compact />);
    const code = screen.getByText(cmd, { exact: false, selector: "code" });
    expect(code).toHaveTextContent(cmd);
    expect(code).not.toHaveClass("truncate");
    expect(code).toHaveClass("whitespace-pre-wrap", "[overflow-wrap:anywhere]");
  });

  it("loads Shiki colours for a known language", async () => {
    render(<CodeBlock code={'if x == "ok"'} language="go" />);
    await waitFor(() => {
      const coloured = document.querySelector("[data-language=go] span[style]");
      expect(coloured).not.toBeNull();
    });
  });

  it("colours keywords, strings and comments", () => {
    expect(tokenize('if x == "ok" // note', "go")).toEqual([
      { kind: "kw", text: "if" },
      { kind: "plain", text: " " },
      { kind: "plain", text: "x" },
      { kind: "plain", text: " " },
      { kind: "plain", text: "=" },
      { kind: "plain", text: "=" },
      { kind: "plain", text: " " },
      { kind: "str", text: '"ok"' },
      { kind: "plain", text: " " },
      { kind: "cmt", text: "// note" },
    ]);
  });
});
