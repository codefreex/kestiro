import * as React from "react";
import type { ThemeName } from "../tokens/tokens";

export type ThemePreference = "system" | ThemeName;

export interface ThemeContextValue {
  /** What the person picked: system, dark or light. */
  preference: ThemePreference;
  /** The theme on screen right now. */
  theme: ThemeName;
  setPreference: (next: ThemePreference) => void;
  /** Flip between dark and light (leaves "system"). */
  toggle: () => void;
}

export const THEME_STORAGE_KEY = "kestiro.theme";

const ThemeContext = React.createContext<ThemeContextValue | null>(null);

function readStored(storageKey: string): ThemePreference | null {
  try {
    const v = window.localStorage.getItem(storageKey);
    return v === "dark" || v === "light" || v === "system" ? v : null;
  } catch {
    return null;
  }
}

function systemTheme(): ThemeName {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return "dark";
  return window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
}

export interface ThemeProviderProps {
  children?: React.ReactNode;
  /** Used when nothing is stored yet. Midnight slate (dark) is the product default. */
  defaultPreference?: ThemePreference;
  /** localStorage key. */
  storageKey?: string;
  /** Element that receives data-theme. Defaults to <html>. */
  target?: () => HTMLElement | null;
}

/**
 * Keeps data-theme on <html> in step with the person's choice (system, dark or light) and
 * remembers it in localStorage. With "system" it follows prefers-color-scheme live.
 */
export function ThemeProvider({
  children,
  defaultPreference = "dark",
  storageKey = THEME_STORAGE_KEY,
  target,
}: ThemeProviderProps) {
  const [preference, setPreferenceState] = React.useState<ThemePreference>(
    () => (typeof window !== "undefined" && readStored(storageKey)) || defaultPreference,
  );
  const [system, setSystem] = React.useState<ThemeName>(systemTheme);

  React.useEffect(() => {
    if (typeof window.matchMedia !== "function") return;
    const mql = window.matchMedia("(prefers-color-scheme: light)");
    const onChange = () => setSystem(mql.matches ? "light" : "dark");
    mql.addEventListener("change", onChange);
    return () => mql.removeEventListener("change", onChange);
  }, []);

  const theme: ThemeName = preference === "system" ? system : preference;

  React.useLayoutEffect(() => {
    const el = target ? target() : document.documentElement;
    if (!el) return;
    el.setAttribute("data-theme", theme);
    el.style.colorScheme = theme;
  }, [theme, target]);

  const setPreference = React.useCallback(
    (next: ThemePreference) => {
      setPreferenceState(next);
      try {
        window.localStorage.setItem(storageKey, next);
      } catch {
        /* storage can be blocked; the choice still applies for this visit */
      }
    },
    [storageKey],
  );

  const toggle = React.useCallback(() => setPreference(theme === "dark" ? "light" : "dark"), [theme, setPreference]);

  const value = React.useMemo<ThemeContextValue>(
    () => ({ preference, theme, setPreference, toggle }),
    [preference, theme, setPreference, toggle],
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

/** Read and change the theme. Throws outside a ThemeProvider so the mistake shows up early. */
export function useTheme(): ThemeContextValue {
  const ctx = React.useContext(ThemeContext);
  if (!ctx) throw new Error("useTheme needs a <ThemeProvider> above it.");
  return ctx;
}

/** Same as useTheme, but returns null outside a provider (for components that work either way). */
export function useOptionalTheme(): ThemeContextValue | null {
  return React.useContext(ThemeContext);
}

/**
 * Inline script for index.html that sets data-theme before React loads, so there is no flash.
 * Put it in <head>: <script>{themeInitScript()}</script> or paste the string.
 */
export function themeInitScript(storageKey = THEME_STORAGE_KEY, defaultPreference: ThemePreference = "dark"): string {
  return `(function(){try{var p=localStorage.getItem(${JSON.stringify(storageKey)})||${JSON.stringify(
    defaultPreference,
  )};var t=p==="system"?(matchMedia("(prefers-color-scheme: light)").matches?"light":"dark"):p;if(t!=="light"&&t!=="dark")t="dark";document.documentElement.setAttribute("data-theme",t);document.documentElement.style.colorScheme=t;}catch(e){document.documentElement.setAttribute("data-theme","dark");}})();`;
}
