import * as React from "react";
import { Command } from "cmdk";
import { Dialog as BaseDialog } from "@base-ui/react/dialog";
import { CornerDownLeft, Search } from "lucide-react";
import { cn } from "../../lib/cn";
import { useShortcut } from "../../lib/shortcuts";
import { scrimClass } from "../Dialog/Dialog";
import { ShortcutKeys } from "../Kbd/Kbd";

export type CommandScope = "command" | "finding" | "agent" | "setting";

export interface CommandItem {
  id: string;
  label: string;
  /** Second line (finding repo, agent status). */
  description?: string;
  /** Group heading ("Suggested", "Findings"). Defaults from the scope. */
  group?: string;
  /** Which prefix finds it: > commands, # findings, @ agents, / settings. Default "command". */
  scope?: CommandScope;
  /** Shown at the end of the row, so people learn shortcuts here. */
  shortcut?: string;
  icon?: React.ReactNode;
  /** Extra words that match (synonyms, ids). */
  keywords?: string[];
  /** Runs when chosen; the palette closes first. Destructive commands open their own confirmation. */
  onSelect: () => void;
}

export const scopePrefixes: Record<string, CommandScope> = { ">": "command", "#": "finding", "@": "agent", "/": "setting" };
const scopeNames: Record<CommandScope, string> = { command: "Commands", finding: "Findings", agent: "Agents", setting: "Settings" };
const scopeOrder: CommandScope[] = ["command", "finding", "agent", "setting"];
const prefixFor: Record<CommandScope, string> = { command: ">", finding: "#", agent: "@", setting: "/" };

const splitWords = (text: string) => text.toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean);

/**
 * How well an item matches what was typed; 0 leaves it out. Best first: the title starts with
 * the text ("stop" → "Stop agents"), every word starts a title word, a keyword starts with it,
 * the words appear in the title, and last every word starts a word of the description. Letters
 * scattered through a description no longer count, so "stop" lists only things about stopping.
 */
export function scoreCommand(item: Pick<CommandItem, "label" | "description" | "keywords">, query: string): number {
  const q = query.trim().toLowerCase().replace(/\s+/g, " ");
  if (!q) return 1;
  const words = q.split(" ");
  const title = item.label.toLowerCase();
  const titleWords = splitWords(item.label);
  const keywords = (item.keywords ?? []).map((k) => k.toLowerCase());
  const keywordWords = keywords.flatMap(splitWords);
  const descWords = splitWords(item.description ?? "");
  const startsOne = (list: string[]) => (w: string) => list.some((t) => t.startsWith(w));
  const wordsOf = (w: string) => splitWords(w);
  // A typed word like "kst-1" is checked as its parts ("kst", "1").
  const every = (test: (w: string) => boolean) => words.every((w) => wordsOf(w).every(test));
  if (title.startsWith(q)) return 100;
  if (every(startsOne(titleWords))) return titleWords[0]?.startsWith(wordsOf(words[0]!)[0] ?? "") ? 90 : 80;
  if (keywords.some((k) => k.startsWith(q))) return 60;
  if (every((w) => startsOne(titleWords)(w) || startsOne(keywordWords)(w))) return 50;
  if (words.every((w) => title.includes(w))) return 40;
  if (every((w) => startsOne(titleWords)(w) || startsOne(keywordWords)(w) || startsOne(descWords)(w))) return 20;
  return 0;
}

function listWords(words: string[]): string {
  if (words.length <= 1) return words.join("");
  return `${words.slice(0, -1).join(", ")} and ${words[words.length - 1]}`;
}

export interface CommandPaletteProps {
  items: ReadonlyArray<CommandItem>;
  /** Item ids shown when the input is empty (recent and context-aware). Default: the first 6. */
  suggestedIds?: ReadonlyArray<string>;
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  /** Shortcut that opens it. Default "mod+k" (Ctrl K, ⌘K). Set null to not register one. */
  hotkey?: string | null;
  /** Unmatched text becomes a request: "Press Enter to ask Kestiro". */
  onAsk?: (text: string) => void;
  placeholder?: string;
  /**
   * Scopes this app offers (> commands, # findings, @ agents, / settings). Default: the scopes
   * the items use. With one scope or none, prefixes are plain text and the hint is hidden.
   */
  scopes?: ReadonlyArray<CommandScope>;
  /** The search field's accessible name. Default: "Search" and the scopes on offer. */
  searchLabel?: string;
  /** The hint at the bottom right. Default: the prefixes on offer; null hides it. */
  scopeHint?: React.ReactNode | null;
  /**
   * Where focus goes on close when the element that opened the palette is gone (a menu item).
   * Otherwise focus returns to that element, or to the page's main region (#k-main).
   */
  returnFocus?: React.RefObject<HTMLElement | null>;
}

const ASK_VALUE = "__kestiro_ask__";

/**
 * One search over everything (⌘K / Ctrl K): commands, findings, agents, settings. Scope prefixes
 * > # @ / narrow it; every row shows its shortcut; unmatched text can become a request.
 */
export function CommandPalette({
  items,
  suggestedIds,
  open,
  onOpenChange,
  hotkey = "mod+k",
  onAsk,
  placeholder = "Search or type a command",
  scopes,
  searchLabel,
  scopeHint,
  returnFocus,
}: CommandPaletteProps) {
  const [innerOpen, setInnerOpen] = React.useState(false);
  const isOpen = open ?? innerOpen;
  const setOpen = React.useCallback(
    (o: boolean) => {
      if (open === undefined) setInnerOpen(o);
      onOpenChange?.(o);
    },
    [open, onOpenChange],
  );
  const [search, setSearch] = React.useState("");
  const [scope, setScope] = React.useState<CommandScope | null>(null);
  const listRef = React.useRef<HTMLDivElement>(null);

  // Remember what had focus when the palette opened, so closing it can go back there.
  const opener = React.useRef<HTMLElement | null>(null);
  const wasOpen = React.useRef(false);
  if (isOpen && !wasOpen.current && typeof document !== "undefined") {
    opener.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  }
  wasOpen.current = isOpen;
  const finalFocus = React.useCallback((): HTMLElement | boolean => {
    const el = opener.current;
    const main = typeof document !== "undefined" ? document.getElementById("k-main") : null;
    if (el && el.isConnected && el !== document.body) return el;
    if (el && !el.isConnected) return returnFocus?.current ?? main ?? true;
    return main ?? returnFocus?.current ?? true;
  }, [returnFocus]);

  const available = React.useMemo<CommandScope[]>(() => {
    const used = new Set<CommandScope>(scopes ?? items.map((i) => i.scope ?? "command"));
    return scopeOrder.filter((s) => used.has(s));
  }, [scopes, items]);
  const hasScopes = available.length > 1;

  useShortcut({
    id: "palette.open",
    keys: hotkey ?? "mod+k",
    description: "Open the command palette",
    group: "General",
    enabled: hotkey !== null,
    allowInInputs: true,
    handler: () => setOpen(!isOpen),
  });

  React.useEffect(() => {
    if (!isOpen) {
      setSearch("");
      setScope(null);
    }
  }, [isOpen]);

  const onInput = (value: string) => {
    const prefixed = value.length >= 1 ? scopePrefixes[value[0]!] : undefined;
    if (!scope && hasScopes && prefixed && available.includes(prefixed)) {
      setScope(prefixed);
      setSearch(value.slice(1).trimStart());
      return;
    }
    setSearch(value);
  };

  // A new search starts at the top of the list.
  React.useEffect(() => {
    if (listRef.current) listRef.current.scrollTop = 0;
  }, [search, scope]);

  const visible = scope ? items.filter((i) => (i.scope ?? "command") === scope) : items;
  const showSuggested = !search && !scope;
  const suggested = showSuggested
    ? (suggestedIds ? suggestedIds.map((id) => items.find((i) => i.id === id)).filter((i): i is CommandItem => !!i) : items.slice(0, 6))
    : [];

  // Ranked by scoreCommand; groups follow their best match, so the best answer is always first.
  const groups = new Map<string, CommandItem[]>();
  if (!showSuggested) {
    const ranked = visible
      .map((item, index) => ({ item, index, score: scoreCommand(item, search) }))
      .filter((r) => r.score > 0)
      .sort((a, b) => b.score - a.score || a.index - b.index);
    for (const { item } of ranked) {
      const g = item.group ?? scopeNames[item.scope ?? "command"];
      if (!groups.has(g)) groups.set(g, []);
      groups.get(g)!.push(item);
    }
  }

  const inputLabel = searchLabel ?? (hasScopes ? `Search ${listWords(available.map((s) => scopeNames[s].toLowerCase()))}` : "Search commands");
  const hint =
    scopeHint === undefined
      ? hasScopes
        ? available.map((s) => `${prefixFor[s]} ${scopeNames[s].toLowerCase()}`).join(" · ")
        : null
      : scopeHint;

  const choose = (item: CommandItem) => {
    setOpen(false);
    // Let the dialog close and focus return before the action runs.
    window.setTimeout(() => item.onSelect(), 0);
  };

  const renderItem = (item: CommandItem) => (
    <Command.Item
      key={item.id}
      value={`${item.id} ${item.label}`}
      keywords={item.keywords}
      onSelect={() => choose(item)}
      className={cn(
        "flex cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 text-body-sm text-text outline-none select-none",
        item.description ? "min-h-11 py-1.5" : "min-h-9",
        // The active row shows focus with a 2px bar, since the field keeps the real focus.
        "data-[selected=true]:bg-hover data-[selected=true]:shadow-[inset_2px_0_0_var(--k-focus)] data-[disabled=true]:cursor-not-allowed data-[disabled=true]:text-text-3",
      )}
    >
      {item.icon ? <span className="inline-flex shrink-0 text-text-2 [&_svg]:size-4">{item.icon}</span> : null}
      <span className="min-w-0 flex-1">
        <span className="block truncate">{item.label}</span>
        {item.description ? <span className="block truncate text-[11px] leading-[14px] text-text-2">{item.description}</span> : null}
      </span>
      {item.shortcut ? <ShortcutKeys keys={item.shortcut} /> : null}
    </Command.Item>
  );

  return (
    <BaseDialog.Root open={isOpen} onOpenChange={(o) => setOpen(o)}>
      <BaseDialog.Portal>
        <BaseDialog.Backdrop className={scrimClass} />
        <BaseDialog.Viewport className="fixed inset-0 z-50 flex items-start justify-center px-3 pt-[12vh]">
          <BaseDialog.Popup
            aria-label="Command palette"
            finalFocus={finalFocus}
            className={cn(
              "w-[640px] max-w-full overflow-hidden rounded-panel border border-border-2 bg-glass-overlay text-text shadow-sheet outline-none k-glass-overlay",
              "transition-[opacity,transform] duration-120 data-[ending-style]:opacity-0 data-[starting-style]:scale-[0.98] data-[starting-style]:opacity-0",
            )}
          >
            <BaseDialog.Title className="sr-only">Command palette</BaseDialog.Title>
            {/* cmdk names the field with this label (aria-labelledby), so it carries the field's name. */}
            <Command label={inputLabel} loop shouldFilter={false}>
              <div className="flex h-[52px] items-center gap-2.5 border-b border-border-1 px-4 focus-within:border-border-3">
                <Search aria-hidden className="size-4 shrink-0 text-text-2" />
                {scope ? (
                  <span className="inline-flex h-[22px] shrink-0 items-center rounded-[5px] bg-verified-bg px-2 text-micro text-link">{scopeNames[scope]}</span>
                ) : null}
                <Command.Input
                  value={search}
                  onValueChange={onInput}
                  onKeyDown={(e) => {
                    if (e.key === "Backspace" && search === "" && scope) {
                      e.preventDefault();
                      setScope(null);
                    }
                  }}
                  placeholder={scope ? `Search ${scopeNames[scope].toLowerCase()}` : placeholder}
                  aria-label={inputLabel}
                  className="k-focus-plain h-full min-w-0 flex-1 border-0 bg-transparent text-[16px] text-text outline-none placeholder:text-text-3"
                />
              </div>
              <Command.List ref={listRef} className="max-h-[360px] overflow-y-auto p-1 [&_[cmdk-group-heading]]:px-2.5 [&_[cmdk-group-heading]]:pt-2 [&_[cmdk-group-heading]]:pb-1 [&_[cmdk-group-heading]]:text-[11px] [&_[cmdk-group-heading]]:font-medium [&_[cmdk-group-heading]]:text-text-2">
                {onAsk ? null : (
                  <Command.Empty className="px-2 py-6 text-center text-label text-text-2">Nothing matches. Try fewer words.</Command.Empty>
                )}
                {showSuggested ? (
                  <Command.Group heading="Suggested">{suggested.map(renderItem)}</Command.Group>
                ) : (
                  [...groups.entries()].map(([g, list]) => (
                    <Command.Group key={g} heading={g}>
                      {list.map(renderItem)}
                    </Command.Group>
                  ))
                )}
                {onAsk && search.trim() ? (
                  <Command.Group heading="Ask">
                    <Command.Item
                      value={ASK_VALUE}
                      onSelect={() => {
                        const text = search.trim();
                        setOpen(false);
                        window.setTimeout(() => onAsk(text), 0);
                      }}
                      className="flex min-h-9 cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 text-body-sm text-text outline-none data-[selected=true]:bg-hover"
                    >
                      <CornerDownLeft aria-hidden className="size-4 text-text-2" />
                      <span className="min-w-0 flex-1 truncate">
                        Ask Kestiro: <span className="font-medium">“{search.trim()}”</span>
                      </span>
                    </Command.Item>
                  </Command.Group>
                ) : null}
              </Command.List>
              <div className="flex gap-3 border-t border-border-1 px-3 py-1.5 text-[11px] text-text-2">
                <span>↑↓ move</span>
                <span>Enter choose</span>
                <span>Esc close</span>
                {hint ? <span className="ml-auto">{hint}</span> : null}
              </div>
            </Command>
          </BaseDialog.Popup>
        </BaseDialog.Viewport>
      </BaseDialog.Portal>
    </BaseDialog.Root>
  );
}
