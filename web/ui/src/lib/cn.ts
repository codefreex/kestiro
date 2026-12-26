import { clsx, type ClassValue } from "clsx";
import { extendTailwindMerge } from "tailwind-merge";
import { colorTokenNames } from "../tokens/tokens";

/**
 * tailwind-merge needs to know Kestiro's theme names, otherwise `text-body` (a font size) and
 * `text-text-2` (a color) look like the same group and one of them is dropped.
 */
const twMerge = extendTailwindMerge({
  extend: {
    theme: {
      color: [...colorTokenNames, "brand-on-surface", "white", "black"],
      text: ["display", "title", "heading", "subheading", "body", "body-sm", "label", "micro", "code"],
      radius: ["control", "menu", "panel", "composer", "pill"],
      shadow: ["popover", "sheet"],
      spacing: ["control-sm", "control-md", "control-lg", "control-touch"],
      font: ["sans", "display", "mono"],
      ease: ["standard", "exit"],
    },
  },
});

/** Join class names and let later Tailwind classes win over earlier ones. */
export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}
