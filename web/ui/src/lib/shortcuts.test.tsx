import { describe, expect, it, vi } from "vitest";
import { act, render } from "@testing-library/react";
import { ShortcutProvider, ShortcutRegistry, formatShortcut, parseShortcut, useShortcut, useShortcutList } from "./shortcuts";

function key(init: KeyboardEventInit, target: EventTarget = window) {
  const e = new KeyboardEvent("keydown", { bubbles: true, cancelable: true, ...init });
  target.dispatchEvent(e);
  return e;
}

describe("shortcut registry", () => {
  it("parses and formats keys", () => {
    expect(parseShortcut("mod+shift+k")[0]).toMatchObject({ key: "k", mod: true, shift: true });
    expect(formatShortcut("mod+k", false)).toBe("Ctrl K");
    expect(formatShortcut("mod+k", true)).toBe("⌘ K");
    expect(formatShortcut("g f", false)).toBe("G then F");
  });

  it("runs single keys, modifiers and sequences; ignores plain keys while typing", () => {
    const reg = new ShortcutRegistry();
    reg.attach(window);
    const a = vi.fn();
    const b = vi.fn();
    const c = vi.fn();
    reg.register({ id: "a", keys: "n", description: "New", handler: a });
    reg.register({ id: "b", keys: "mod+k", description: "Palette", handler: b });
    reg.register({ id: "c", keys: "g f", description: "Findings", handler: c });
    key({ key: "n" });
    expect(a).toHaveBeenCalledTimes(1);
    key({ key: "k", ctrlKey: true });
    expect(b).toHaveBeenCalledTimes(1);
    key({ key: "g" });
    key({ key: "f" });
    expect(c).toHaveBeenCalledTimes(1);

    const input = document.createElement("input");
    document.body.appendChild(input);
    key({ key: "n" }, input);
    expect(a).toHaveBeenCalledTimes(1);
    key({ key: "k", ctrlKey: true }, input);
    expect(b).toHaveBeenCalledTimes(2);
    input.remove();
    reg.detach();
  });

  it("lists registered shortcuts for the help dialog and drops them on unmount", () => {
    const reg = new ShortcutRegistry();
    let list: { id: string }[] = [];
    function Uses() {
      useShortcut({ id: "x", keys: "x", description: "Do x", handler: () => {} });
      return null;
    }
    function Lister() {
      list = useShortcutList();
      return null;
    }
    const { rerender } = render(
      <ShortcutProvider registry={reg}>
        <Uses />
        <Lister />
      </ShortcutProvider>,
    );
    expect(list.map((s) => s.id)).toEqual(["x"]);
    act(() =>
      rerender(
        <ShortcutProvider registry={reg}>
          <Lister />
        </ShortcutProvider>,
      ),
    );
    expect(list).toEqual([]);
  });

  it("passive entries are listed but never fire", () => {
    const reg = new ShortcutRegistry();
    reg.attach(window);
    const h = vi.fn();
    reg.register({ id: "p", keys: "j", description: "Next row", handler: h, passive: true });
    key({ key: "j" });
    expect(h).not.toHaveBeenCalled();
    expect(reg.list().map((s) => s.id)).toEqual(["p"]);
    reg.detach();
  });
});
