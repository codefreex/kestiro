import { usePersistentState } from "@kestiro/ui";

/**
 * Single-key shortcuts (c, f, j, k and the "g then letter" sequences) can be turned off, for people
 * who use speech input or a screen reader (WCAG 2.1.4). On by default; the choice stays on this computer.
 */
export function useSingleKeys(): [boolean, (on: boolean) => void] {
  return usePersistentState<boolean>("kestiro.console.single-keys", true);
}
