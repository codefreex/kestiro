import * as React from "react";
import { useShortcut, useShortcutList, type ShortcutInfo } from "../../lib/shortcuts";
import { Dialog } from "../Dialog/Dialog";
import { ShortcutKeys } from "../Kbd/Kbd";

export interface ShortcutHelpProps {
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  /** Shortcut that opens the help. Default "?". Set null to not register one. */
  hotkey?: string | null;
}

/** Lists every shortcut in the registry, grouped. Opens with "?". */
export function ShortcutHelp({ open, onOpenChange, hotkey = "?" }: ShortcutHelpProps) {
  const [innerOpen, setInnerOpen] = React.useState(false);
  const isOpen = open ?? innerOpen;
  const setOpen = (o: boolean) => {
    if (open === undefined) setInnerOpen(o);
    onOpenChange?.(o);
  };
  useShortcut({
    id: "help.shortcuts",
    keys: hotkey ?? "?",
    description: "Show keyboard shortcuts",
    group: "General",
    enabled: hotkey !== null,
    handler: () => setOpen(true),
  });
  const list = useShortcutList();
  const groups = React.useMemo(() => {
    const m = new Map<string, ShortcutInfo[]>();
    const seen = new Set<string>();
    for (const s of list) {
      const dedupe = `${s.keys}|${s.description}`;
      if (seen.has(dedupe)) continue;
      seen.add(dedupe);
      const g = s.group ?? "General";
      if (!m.has(g)) m.set(g, []);
      m.get(g)!.push(s);
    }
    return [...m.entries()];
  }, [list]);

  return (
    <Dialog open={isOpen} onOpenChange={setOpen} title="Keyboard shortcuts" description="Shortcuts for moving around and stopping agents." size="lg">
      <div className="grid gap-x-8 gap-y-5 pb-3 sm:grid-cols-2">
        {groups.length === 0 ? <p className="text-body-sm text-text-2">No shortcuts are active on this page.</p> : null}
        {groups.map(([group, items]) => (
          <section key={group} aria-label={group}>
            <h3 className="mb-1.5 text-label text-text-2">{group}</h3>
            <dl className="flex flex-col">
              {items.map((s) => (
                <div key={s.id} className="flex min-h-8 items-center justify-between gap-4 border-b border-border-1 py-1">
                  <dt className="text-body-sm text-text">{s.description}</dt>
                  <dd>
                    <ShortcutKeys keys={s.keys} />
                  </dd>
                </div>
              ))}
            </dl>
          </section>
        ))}
      </div>
    </Dialog>
  );
}
