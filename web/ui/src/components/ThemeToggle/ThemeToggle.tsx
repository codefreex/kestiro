import { Moon, Sun } from "lucide-react";
import { useOptionalTheme } from "../../theme/ThemeProvider";
import { IconButton } from "../IconButton/IconButton";

/** Theme switch for pages outside the app shell (the shell has its own). Nothing outside a ThemeProvider. */
export function ThemeToggle() {
  const ctx = useOptionalTheme();
  if (!ctx) return null;
  const dark = ctx.theme === "dark";
  return <IconButton variant="ghost" label={dark ? "Use the light theme" : "Use the dark theme"} icon={dark ? <Sun /> : <Moon />} onClick={ctx.toggle} />;
}
