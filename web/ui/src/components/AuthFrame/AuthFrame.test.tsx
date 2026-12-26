import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { AuthFrame } from "./AuthFrame";
import { CodeField } from "../CodeField/CodeField";
import { KIND, SAMPLE, codeGrid } from "../CodeField/sample";
import { Button } from "../Button/Button";
import { Field } from "../Field/Field";
import { Input } from "../Input/Input";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

const original = window.matchMedia;
afterEach(() => {
  window.matchMedia = original;
  vi.restoreAllMocks();
});

describe("AuthFrame", () => {
  const page = (
    <AuthFrame title="Sign in to Kestiro" description="Welcome back." logo={<a href="/">Kestiro</a>} footer={<a href="/up">Create an account</a>} links={<a href="/terms">Terms</a>}>
      <form>
        <Field label="Email">
          <Input type="email" />
        </Field>
        <Button type="submit" variant="primary" block>
          Sign in
        </Button>
      </form>
    </AuthFrame>
  );

  it("names its one section by the title and passes the accessibility check in both themes", async () => {
    const { unmount } = render(page);
    expect(screen.getByRole("region", { name: "Sign in to Kestiro" })).toContainElement(screen.getByLabelText("Email"));
    expect(screen.getByRole("contentinfo")).toHaveTextContent("Terms");
    unmount();
    await expectAccessibleInBothThemes(() => page);
  });

  it("shows the code background behind the form, out of the way of clicks and screen readers", async () => {
    const { container } = render(page);
    const field = await waitFor(() => {
      const el = container.querySelector("[data-code-field]");
      expect(el).not.toBeNull();
      return el!;
    });
    expect(field).toHaveAttribute("aria-hidden", "true");
    expect(field.className).toMatch(/pointer-events-none/);
    expect(field.className).toMatch(/-z-10/);
    expect(container.querySelector("img")).toBeNull();
  });
});

describe("AuthFrame without its background", () => {
  it("still shows the form when the background cannot load", async () => {
    vi.resetModules();
    vi.doMock("../CodeField/CodeField", () => {
      throw new TypeError("Failed to fetch dynamically imported module");
    });
    const { AuthFrame: Fresh } = await import("./AuthFrame");
    const { container } = render(
      <Fresh title="Sign in to Kestiro">
        <button type="button">Sign in</button>
      </Fresh>,
    );
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.getByRole("button", { name: "Sign in" })).toBeInTheDocument();
    expect(container.querySelector("[data-code-field]")).toBeNull();
    vi.doUnmock("../CodeField/CodeField");
  });
});

describe("CodeField", () => {
  it("is one still picture under Reduce Motion", () => {
    window.matchMedia = ((query: string) => ({ ...original(query), matches: query.includes("prefers-reduced-motion"), addEventListener: () => {}, removeEventListener: () => {} })) as typeof window.matchMedia;
    const { container } = render(<CodeField />);
    expect(container.querySelector("[data-code-field]")).toHaveAttribute("data-code-field", "still");
  });

  it("leaves the page plain where the browser cannot draw it", () => {
    const { container } = render(<CodeField />);
    expect(container.querySelector("canvas")).toBeNull();
  });
});

describe("the code in the background", () => {
  const grid = codeGrid();
  const text = (line: number) =>
    Array.from({ length: grid.columns }, (_, i) => {
      const g = grid.cells[(line * grid.columns + i) * 2]!;
      return g ? String.fromCharCode(g + 32) : " ";
    }).join("");
  const all = Array.from({ length: grid.lines }, (_, i) => text(i));

  it("fills a grid that repeats without a seam, with an empty gap between columns", () => {
    expect(Math.log2(grid.columns) % 1).toBe(0);
    expect(Math.log2(grid.lines) % 1).toBe(0);
    for (const line of all) expect(line.slice(-2)).toBe("  ");
    expect(all.filter((l) => l.trim()).length).toBeGreaterThan(grid.lines * 0.7);
  });

  it("uses every piece of the sample and never shows the marks around a flaw", () => {
    for (const first of SAMPLE.trim().split(/\n\n+/).map((p) => p.split("\n")[0]!.replace(/[«»]/g, "").slice(0, 50).trimEnd())) {
      expect(all.some((l) => l.startsWith(first)), first).toBe(true);
    }
    expect(all.join("")).not.toMatch(/[«»]/);
    const flawed = [...grid.cells].filter((v, i) => i % 2 === 1 && v === KIND.flaw).length;
    expect(flawed).toBeGreaterThan(100);
  });

  it("has no line that is cut off at the edge of its column", () => {
    const long = SAMPLE.split("\n").filter((l) => l.replace(/[«»]/g, "").replace(/\t/g, "    ").length > grid.columns - 2);
    expect(long).toEqual([]);
  });

  it("holds nothing that looks like a real key, address or person", () => {
    expect(SAMPLE).not.toMatch(/https?:|@[\w-]+\.\w|\b\d{1,3}(\.\d{1,3}){3}\b|(secret|token|key)\s*[:=]\s*["'][^"']+["']/i);
  });
});
