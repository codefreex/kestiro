import * as React from "react";

/**
 * What a page puts in the workspace top bar: its title (a thread's title pill, a view name) and
 * its controls (live cost, the right-panel toggle). Pages render <PageChrome/>; the shell draws it.
 */
export interface ChromeState {
  title?: React.ReactNode;
  actions?: React.ReactNode;
  /** The page fills the workspace edge to edge and scrolls itself (threads, the split Findings view). */
  bleed?: boolean;
}

type Setter = (owner: symbol, state: ChromeState | null) => void;

const ChromeSetContext = React.createContext<Setter | null>(null);
const ChromeValueContext = React.createContext<ChromeState>({});

export function ChromeProvider({ children }: { children: React.ReactNode }) {
  const [entry, setEntry] = React.useState<{ owner: symbol; state: ChromeState } | null>(null);
  const set = React.useCallback<Setter>((owner, state) => {
    setEntry((cur) => {
      if (state) return { owner, state };
      // Only the page that set the chrome may clear it (a new page may already own it).
      return cur && cur.owner === owner ? null : cur;
    });
  }, []);
  return (
    <ChromeSetContext.Provider value={set}>
      <ChromeValueContext.Provider value={entry?.state ?? {}}>{children}</ChromeValueContext.Provider>
    </ChromeSetContext.Provider>
  );
}

export function useChrome(): ChromeState {
  return React.useContext(ChromeValueContext);
}

/** Sets the top bar for as long as the calling page is on screen. */
export function PageChrome({ title, actions, bleed }: ChromeState) {
  const set = React.useContext(ChromeSetContext);
  const owner = React.useRef(Symbol("page")).current;
  React.useLayoutEffect(() => {
    set?.(owner, { title, actions, bleed });
  });
  React.useLayoutEffect(() => () => set?.(owner, null), [set, owner]);
  return null;
}
