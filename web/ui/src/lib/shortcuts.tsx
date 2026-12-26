import * as React from "react";

/**
 * One shortcut registry for the whole app. Every keyboard shortcut is registered with
 * `useShortcut`, so the help dialog and the command palette can list all of them.
 *
 * Key syntax:
 *   "mod+k"   Ctrl+K on Windows and Linux, Cmd+K on macOS
 *   "shift+x" modifiers: mod, ctrl, alt, shift, meta
 *   "?"       a printed symbol (Shift is implied)
 *   "g f"     a sequence: press g, then f within one second
 */
export interface ShortcutDefinition {
  /** Unique id, also used to remove it. */
  id: string;
  /** Key combination, see the syntax above. */
  keys: string;
  /** What it does, in plain words: "Open the command palette". */
  description: string;
  /** Group label in the help dialog ("General", "Findings"). */
  group?: string;
  /** Runs when the keys are pressed. */
  handler: (event: KeyboardEvent) => void;
  /** Off while false. Default true. */
  enabled?: boolean;
  /** Fire even while typing in an input. Combos with mod/ctrl/meta/alt always fire. */
  allowInInputs?: boolean;
  /** Keep the browser default action. Default false. */
  keepDefault?: boolean;
  /**
   * Listed in the help dialog, but handled by a focused component itself (table j/k, list
   * arrows). The global listener ignores it.
   */
  passive?: boolean;
}

export type ShortcutInfo = Pick<ShortcutDefinition, "id" | "keys" | "description" | "group">;

interface ParsedStroke {
  key: string;
  mod: boolean;
  ctrl: boolean;
  alt: boolean;
  shift: boolean;
  meta: boolean;
}

export function isMac(): boolean {
  if (typeof navigator === "undefined") return false;
  const platform =
    (navigator as Navigator & { userAgentData?: { platform?: string } }).userAgentData?.platform ?? navigator.platform ?? "";
  return /mac|iphone|ipad|ipod/i.test(platform);
}

const KEY_ALIASES: Record<string, string> = {
  esc: "escape",
  return: "enter",
  space: " ",
  up: "arrowup",
  down: "arrowdown",
  left: "arrowleft",
  right: "arrowright",
  del: "delete",
};

export function parseShortcut(keys: string): ParsedStroke[] {
  return keys
    .trim()
    .split(/\s+/)
    .map((stroke) => {
      const parts = stroke.toLowerCase().split("+");
      // "shift++" style: a trailing empty part means the key is "+"
      let key = parts.pop() ?? "";
      if (key === "" && parts.length > 0) {
        parts.pop();
        key = "+";
      }
      key = KEY_ALIASES[key] ?? key;
      return {
        key,
        mod: parts.includes("mod"),
        ctrl: parts.includes("ctrl"),
        alt: parts.includes("alt") || parts.includes("option"),
        shift: parts.includes("shift"),
        meta: parts.includes("meta") || parts.includes("cmd"),
      };
    });
}

function isSymbolKey(key: string): boolean {
  return key.length === 1 && !/[a-z0-9]/.test(key);
}

/** Physical punctuation keys, for chords where Shift changes the printed symbol ("." becomes ">"). */
const PUNCTUATION_CODES: Record<string, string> = {
  period: ".",
  comma: ",",
  slash: "/",
  semicolon: ";",
  quote: "'",
  bracketleft: "[",
  bracketright: "]",
  minus: "-",
  equal: "=",
  backquote: "`",
};

export function matchesStroke(stroke: ParsedStroke, event: KeyboardEvent, mac = isMac()): boolean {
  const key = event.key.toLowerCase();
  if (key !== stroke.key) {
    // Fall back to the physical key for letters and digits (keyboard layouts, Alt combos), and
    // for punctuation in chords that name Shift ("mod+shift+." is Ctrl Shift full stop).
    const code = event.code?.toLowerCase() ?? "";
    const fromCode = code.startsWith("key")
      ? code.slice(3)
      : code.startsWith("digit")
        ? code.slice(5)
        : stroke.shift && event.shiftKey
          ? (PUNCTUATION_CODES[code] ?? "")
          : "";
    if (fromCode !== stroke.key) return false;
  }
  const wantCtrl = stroke.ctrl || (stroke.mod && !mac);
  const wantMeta = stroke.meta || (stroke.mod && mac);
  if (event.ctrlKey !== wantCtrl) return false;
  if (event.metaKey !== wantMeta) return false;
  if (event.altKey !== stroke.alt) return false;
  if (!isSymbolKey(stroke.key) && event.shiftKey !== stroke.shift) return false;
  return true;
}

/** "mod+k" → "Ctrl K" (or "⌘ K" on macOS); "g f" → "G then F". */
export function formatShortcut(keys: string, mac = isMac()): string {
  return parseShortcut(keys)
    .map((s) => {
      const out: string[] = [];
      if (s.mod) out.push(mac ? "⌘" : "Ctrl");
      if (s.ctrl) out.push("Ctrl");
      if (s.meta) out.push(mac ? "⌘" : "Win");
      if (s.alt) out.push(mac ? "⌥" : "Alt");
      if (s.shift) out.push(mac ? "⇧" : "Shift");
      out.push(keyLabel(s.key));
      return out.join(" ");
    })
    .join(" then ");
}

/** The separate key caps for rendering <kbd> elements. */
export function shortcutKeyCaps(keys: string, mac = isMac()): string[][] {
  return parseShortcut(keys).map((s) => {
    const caps: string[] = [];
    if (s.mod) caps.push(mac ? "⌘" : "Ctrl");
    if (s.ctrl) caps.push("Ctrl");
    if (s.meta) caps.push(mac ? "⌘" : "Win");
    if (s.alt) caps.push(mac ? "⌥" : "Alt");
    if (s.shift) caps.push(mac ? "⇧" : "Shift");
    caps.push(keyLabel(s.key));
    return caps;
  });
}

function keyLabel(key: string): string {
  const named: Record<string, string> = {
    escape: "Esc",
    enter: "Enter",
    " ": "Space",
    arrowup: "↑",
    arrowdown: "↓",
    arrowleft: "←",
    arrowright: "→",
    backspace: "Backspace",
    delete: "Delete",
    tab: "Tab",
  };
  return named[key] ?? (key.length === 1 ? key.toUpperCase() : key[0]!.toUpperCase() + key.slice(1));
}

function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (target.isContentEditable) return true;
  const tag = target.tagName;
  if (tag === "TEXTAREA" || tag === "SELECT") return true;
  if (tag === "INPUT") {
    const type = (target as HTMLInputElement).type;
    return !["checkbox", "radio", "button", "submit", "reset", "range", "color", "file"].includes(type);
  }
  return target.getAttribute("role") === "combobox" || target.getAttribute("role") === "textbox";
}

const SEQUENCE_TIMEOUT_MS = 1000;

export class ShortcutRegistry {
  private entries = new Map<string, ShortcutDefinition>();
  private order: string[] = [];
  private listeners = new Set<() => void>();
  private snapshot: ShortcutInfo[] = [];
  private pending: { id: string; index: number; at: number }[] = [];
  private attachedTo: Window | null = null;

  register(def: ShortcutDefinition): () => void {
    if (!this.entries.has(def.id)) this.order.push(def.id);
    this.entries.set(def.id, def);
    this.emit();
    this.attach();
    return () => this.unregister(def.id, def);
  }

  /** Update the handler without re-rendering the list (used for fresh closures). */
  update(def: ShortcutDefinition): void {
    if (this.entries.has(def.id)) this.entries.set(def.id, def);
  }

  unregister(id: string, only?: ShortcutDefinition): void {
    const current = this.entries.get(id);
    if (!current || (only && current !== only && current.keys !== only.keys)) return;
    this.entries.delete(id);
    this.order = this.order.filter((x) => x !== id);
    this.emit();
  }

  list(): ShortcutInfo[] {
    return this.snapshot;
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  getSnapshot = (): ShortcutInfo[] => this.snapshot;

  private emit() {
    this.snapshot = this.order
      .map((id) => this.entries.get(id))
      .filter((d): d is ShortcutDefinition => !!d && d.enabled !== false)
      .map(({ id, keys, description, group }) => ({ id, keys, description, group }));
    this.listeners.forEach((l) => l());
  }

  attach(win: Window | undefined = typeof window === "undefined" ? undefined : window) {
    if (!win || this.attachedTo === win) return;
    this.detach();
    win.addEventListener("keydown", this.onKeyDown);
    this.attachedTo = win;
  }

  detach() {
    this.attachedTo?.removeEventListener("keydown", this.onKeyDown);
    this.attachedTo = null;
  }

  /** Handle a key event. Public so tests and embedded views can feed events in. */
  onKeyDown = (event: KeyboardEvent) => {
    if (event.defaultPrevented || event.isComposing) return;
    const mac = isMac();
    const typing = isTypingTarget(event.target);
    const now = Date.now();
    this.pending = this.pending.filter((p) => now - p.at < SEQUENCE_TIMEOUT_MS);

    // Continue sequences that are in progress.
    for (const p of this.pending) {
      const def = this.entries.get(p.id);
      if (!def || def.enabled === false) continue;
      const strokes = parseShortcut(def.keys);
      const stroke = strokes[p.index];
      if (stroke && matchesStroke(stroke, event, mac)) {
        if (p.index === strokes.length - 1) {
          this.pending = [];
          if (def.keepDefault !== true) event.preventDefault();
          def.handler(event);
          return;
        }
        p.index += 1;
        p.at = now;
        return;
      }
    }
    this.pending = [];

    // Last registered wins when two shortcuts share keys.
    for (let i = this.order.length - 1; i >= 0; i--) {
      const def = this.entries.get(this.order[i]!);
      if (!def || def.enabled === false || def.passive) continue;
      const strokes = parseShortcut(def.keys);
      const first = strokes[0]!;
      const hasModifier = first.mod || first.ctrl || first.meta || first.alt;
      if (typing && !def.allowInInputs && !hasModifier) continue;
      if (!matchesStroke(first, event, mac)) continue;
      if (strokes.length === 1) {
        if (def.keepDefault !== true) event.preventDefault();
        def.handler(event);
        return;
      }
      this.pending.push({ id: def.id, index: 1, at: now });
    }
  };
}

let globalRegistry: ShortcutRegistry | null = null;
function getGlobalRegistry(): ShortcutRegistry {
  if (!globalRegistry) globalRegistry = new ShortcutRegistry();
  return globalRegistry;
}

const ShortcutContext = React.createContext<ShortcutRegistry | null>(null);

/** Optional: scope shortcuts to one registry (tests, embedded consoles). Without it, one global registry is used. */
export function ShortcutProvider({ children, registry }: { children?: React.ReactNode; registry?: ShortcutRegistry }) {
  const [reg] = React.useState(() => registry ?? new ShortcutRegistry());
  React.useEffect(() => {
    reg.attach();
    return () => reg.detach();
  }, [reg]);
  return <ShortcutContext.Provider value={reg}>{children}</ShortcutContext.Provider>;
}

export function useShortcutRegistry(): ShortcutRegistry {
  return React.useContext(ShortcutContext) ?? getGlobalRegistry();
}

/** Register a keyboard shortcut while the component is mounted. */
export function useShortcut(def: ShortcutDefinition): void {
  const registry = useShortcutRegistry();
  const handlerRef = React.useRef(def.handler);
  handlerRef.current = def.handler;
  const { id, keys, description, group, enabled, allowInInputs, keepDefault, passive } = def;
  React.useEffect(() => {
    return registry.register({
      id,
      keys,
      description,
      group,
      enabled,
      allowInInputs,
      keepDefault,
      passive,
      handler: (e) => handlerRef.current(e),
    });
  }, [registry, id, keys, description, group, enabled, allowInInputs, keepDefault, passive]);
}

/** Every shortcut that is registered and enabled right now, in registration order. */
export function useShortcutList(): ShortcutInfo[] {
  const registry = useShortcutRegistry();
  return React.useSyncExternalStore(registry.subscribe, registry.getSnapshot, registry.getSnapshot);
}

/** List shortcuts that a focused component handles itself, so the help dialog shows them. */
export function useShortcutDocs(docs: ReadonlyArray<Omit<ShortcutInfo, "id"> & { id: string }>, enabled = true): void {
  const registry = useShortcutRegistry();
  const key = JSON.stringify(docs);
  React.useEffect(() => {
    if (!enabled) return;
    const parsed = JSON.parse(key) as ShortcutInfo[];
    const offs = parsed.map((d) => registry.register({ ...d, passive: true, handler: () => {} }));
    return () => offs.forEach((off) => off());
  }, [registry, key, enabled]);
}
