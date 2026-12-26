import * as React from "react";
import { useNavigate } from "react-router";
import { copyText, usePins, useTheme, useToast, type CommandItem } from "@kestiro/ui";
import { Keyboard, Map as MapIcon, Moon, OctagonX, Pin, PinOff, Sun, Terminal, Volume2, VolumeX } from "lucide-react";
import { routeMeta, hrefFor, STOP_PATH } from "./routeMeta";
import { sound, useSoundEnabled } from "../lib/sound";
import { usePreferences, useSavePreferences } from "../api";

/** Settings sections, reachable from the palette with the / scope. */
export const settingsSections = [
  { id: "models", label: "Models" },
  { id: "budget", label: "Budgets" },
  { id: "automation", label: "Automation levels" },
  { id: "confirming", label: "Confirming it is you" },
  { id: "aicheck", label: "AI result check" },
  { id: "alerts", label: "Alerts" },
  { id: "notifications", label: "Notifications" },
  { id: "tools", label: "Tools" },
  { id: "appearance", label: "Sound and theme" },
] as const;

/**
 * Everything the command palette offers: every page (with its shortcut), the actions, and the
 * settings sections. Feature pages add their own items with `usePaletteItems` (see README).
 */
export function useCommands({
  openShortcuts,
  openStop,
  currentPage,
}: {
  openShortcuts: () => void;
  /** Opens the "Stop every agent?" dialog with the large hold button. */
  openStop?: () => void;
  /** The page on screen, for "Pin this page". */
  currentPage?: { id: string; label: string; href: string };
}): CommandItem[] {
  const navigate = useNavigate();
  const pins = usePins("console");
  const theme = useTheme();
  const toast = useToast();
  const [soundOn, setSoundOn] = useSoundEnabled();
  const prefs = usePreferences();
  const savePrefs = useSavePreferences();

  return React.useMemo<CommandItem[]>(() => {
    const copy = (cmd: string) => async () => {
      const ok = await copyText(cmd);
      toast.show(ok ? { tone: "success", title: "Copied the command", description: cmd } : { tone: "error", title: "Could not copy", description: cmd });
    };
    const pages: CommandItem[] = routeMeta.map((r) => {
      const Icon = r.icon;
      return {
        id: `go.${r.id}`,
        label: `Go to ${r.title}`,
        description: r.description,
        group: "Go to",
        shortcut: r.shortcut,
        icon: <Icon />,
        keywords: [r.title, ...(r.keywords ?? [])],
        onSelect: () => navigate(hrefFor(r)),
      };
    });
    pages.push({
      id: "go.code-map",
      label: "Go to Code map",
      description: "Files with findings, sized by code and coloured by the most serious finding.",
      group: "Go to",
      icon: <MapIcon />,
      keywords: ["map", "repo map", "treemap", "files", "code"],
      onSelect: () => navigate("/findings/map"),
    });
    const toggleSound = () => {
      const next = !soundOn;
      setSoundOn(next);
      if (prefs.data) savePrefs.mutate({ ...prefs.data, sound_enabled: next });
      if (next) {
        sound.unlock();
        sound.play("brand-sting");
      }
      toast.show({ title: next ? "Turned sound on" : "Turned sound off" });
    };
    const actions: CommandItem[] = [
      {
        id: "action.stop",
        label: "Stop agents",
        description: "Hold the button for 1 second to stop every agent.",
        group: "Actions",
        icon: <OctagonX />,
        shortcut: "mod+shift+.",
        keywords: ["kill switch", "stop all", "emergency", "halt"],
        onSelect: () => (openStop ? openStop() : navigate(STOP_PATH)),
      },
      {
        id: "action.theme",
        label: theme.theme === "dark" ? "Switch to light theme" : "Switch to dark theme",
        group: "Actions",
        icon: theme.theme === "dark" ? <Sun /> : <Moon />,
        keywords: ["theme", "dark", "light", "appearance"],
        onSelect: theme.toggle,
      },
      {
        id: "action.sound",
        label: soundOn ? "Turn sound off" : "Turn sound on",
        group: "Actions",
        icon: soundOn ? <VolumeX /> : <Volume2 />,
        keywords: ["sound", "audio", "mute"],
        onSelect: toggleSound,
      },
      {
        id: "action.shortcuts",
        label: "Show keyboard shortcuts",
        group: "Actions",
        shortcut: "?",
        icon: <Keyboard />,
        keywords: ["keys", "help", "hotkeys"],
        onSelect: openShortcuts,
      },
      ...(currentPage
        ? [
            pins.isPinned(currentPage.id)
              ? {
                  id: "action.pin",
                  label: "Unpin this page",
                  description: `Remove ${currentPage.label} from the top of the menu`,
                  group: "Actions",
                  icon: <PinOff />,
                  keywords: ["pin", "unpin", "favorite"],
                  onSelect: () => pins.unpin(currentPage.id),
                }
              : {
                  id: "action.pin",
                  label: "Pin this page",
                  description: pins.full ? "Up to 5 pins. Unpin one first." : `Keep ${currentPage.label} at the top of the menu`,
                  group: "Actions",
                  icon: <Pin />,
                  keywords: ["pin", "favorite", "bookmark"],
                  onSelect: () => (pins.full ? toast.show({ title: "Up to 5 pins", description: "Unpin a page first." }) : pins.pin(currentPage)),
                },
          ]
        : []),
      { id: "action.copy-scan", label: "Copy the scan command", description: "kestiro scan .", group: "Actions", icon: <Terminal />, keywords: ["scan", "terminal"], onSelect: copy("kestiro scan .") },
      {
        id: "action.copy-hooks",
        label: "Copy the agent hooks command",
        description: "kestiro guard hooks install",
        group: "Actions",
        icon: <Terminal />,
        keywords: ["guard", "hooks", "install", "terminal"],
        onSelect: copy("kestiro guard hooks install"),
      },
    ];
    const settings: CommandItem[] = settingsSections.map((s) => ({
      id: `setting.${s.id}`,
      label: s.label,
      group: "Settings",
      scope: "setting",
      keywords: ["settings", s.label],
      onSelect: () => navigate(`/settings?section=${s.id}`),
    }));
    return [...actions.slice(0, 1), ...pages, ...actions.slice(1), ...settings];
  }, [navigate, theme, toast, soundOn, setSoundOn, prefs.data, savePrefs, openShortcuts, openStop, currentPage, pins]);
}
