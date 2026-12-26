import { describe, expect, it } from "vitest";
import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { THEME_STORAGE_KEY, ThemeProvider, themeInitScript, useTheme } from "./ThemeProvider";

function Probe() {
  const t = useTheme();
  return (
    <div>
      <span data-testid="pref">{t.preference}</span>
      <span data-testid="theme">{t.theme}</span>
      <button type="button" onClick={t.toggle}>
        toggle
      </button>
      <button type="button" onClick={() => t.setPreference("system")}>
        system
      </button>
    </div>
  );
}

describe("ThemeProvider", () => {
  it("defaults to dark (Midnight slate) and sets data-theme on <html>", () => {
    render(
      <ThemeProvider>
        <Probe />
      </ThemeProvider>,
    );
    expect(document.documentElement).toHaveAttribute("data-theme", "dark");
    expect(screen.getByTestId("theme")).toHaveTextContent("dark");
  });

  it("toggles and remembers the choice in localStorage", async () => {
    const user = userEvent.setup();
    const { unmount } = render(
      <ThemeProvider>
        <Probe />
      </ThemeProvider>,
    );
    await user.click(screen.getByText("toggle"));
    expect(document.documentElement).toHaveAttribute("data-theme", "light");
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe("light");
    unmount();
    render(
      <ThemeProvider>
        <Probe />
      </ThemeProvider>,
    );
    expect(screen.getByTestId("theme")).toHaveTextContent("light");
  });

  it("follows the system setting when set to system", async () => {
    const user = userEvent.setup();
    let listener: (() => void) | null = null;
    let light = true;
    const original = window.matchMedia;
    window.matchMedia = ((q: string) => ({
      get matches() {
        return q.includes("light") ? light : false;
      },
      media: q,
      addEventListener: (_: string, l: () => void) => (listener = l),
      removeEventListener: () => {},
    })) as unknown as typeof window.matchMedia;
    try {
      render(
        <ThemeProvider>
          <Probe />
        </ThemeProvider>,
      );
      await user.click(screen.getByText("system"));
      expect(screen.getByTestId("pref")).toHaveTextContent("system");
      expect(document.documentElement).toHaveAttribute("data-theme", "light");
      light = false;
      act(() => listener?.());
      expect(document.documentElement).toHaveAttribute("data-theme", "dark");
    } finally {
      window.matchMedia = original;
    }
  });

  it("useTheme outside a provider explains the fix", () => {
    expect(() => render(<Probe />)).toThrow(/ThemeProvider/);
  });

  it("ships an init script that sets the theme before React loads", () => {
    localStorage.setItem(THEME_STORAGE_KEY, "light");
    new Function(themeInitScript())();
    expect(document.documentElement).toHaveAttribute("data-theme", "light");
  });
});
