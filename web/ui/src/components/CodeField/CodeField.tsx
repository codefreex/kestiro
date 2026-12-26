import * as React from "react";
import { cn } from "../../lib/cn";
import { useReducedMotion } from "../../lib/hooks";
import { leaveEngine, takeEngine } from "./engine";

export interface CodeFieldProps {
  /** The code stays away from this element (the form), so its text keeps a plain background. */
  clear?: React.RefObject<HTMLElement | null>;
  className?: string;
}

/**
 * A page background made of tiny lines of code. A lens follows the pointer and enlarges the code
 * under it: risky pieces show in red, and turn green where the lens looks closely. The drift rests
 * five seconds after the last pointer move or key. Under Reduce Motion it is one still picture.
 *
 * Decoration only: hidden from screen readers, never in the way of a click, and simply absent where
 * the browser cannot draw it. Place it in a positioned parent, behind the content.
 */
export function CodeField({ clear, className }: CodeFieldProps) {
  const host = React.useRef<HTMLDivElement>(null);
  const still = useReducedMotion();
  const [ready, setReady] = React.useState(false);

  React.useEffect(() => {
    const el = host.current;
    const engine = el && takeEngine(still);
    if (!el || !engine) return;
    engine.canvas.style.cssText = "display:block;width:100%;height:100%";
    el.append(engine.canvas);

    const place = () => {
      const box = el.getBoundingClientRect();
      engine.setSize(Math.round(box.width), Math.round(box.height));
      const c = clear?.current?.getBoundingClientRect();
      engine.setClear(c ? { x: c.left - box.left, y: c.top - box.top, width: c.width, height: c.height } : { x: box.width / 2, y: -9999, width: 0, height: 0 });
    };
    place();
    setReady(true);

    const sizes = new ResizeObserver(place);
    sizes.observe(el);
    if (clear?.current) sizes.observe(clear.current);
    const theme = new MutationObserver(() => engine.readColors());
    theme.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme", "class", "style"] });
    engine.readColors();

    const move = (e: PointerEvent) => {
      const box = el.getBoundingClientRect();
      engine.pointer(e.clientX - box.left, e.clientY - box.top);
    };
    const up = (e: PointerEvent) => {
      if (e.pointerType !== "mouse") engine.pointerGone();
    };
    const gone = () => engine.pointerGone();
    const wake = () => engine.wake();
    window.addEventListener("pointermove", move, { passive: true });
    window.addEventListener("pointerdown", move, { passive: true });
    window.addEventListener("pointerup", up, { passive: true });
    window.addEventListener("pointercancel", gone, { passive: true });
    document.documentElement.addEventListener("pointerleave", gone);
    window.addEventListener("blur", gone);
    window.addEventListener("keydown", wake, { passive: true });
    window.addEventListener("scroll", place, { passive: true });
    return () => {
      sizes.disconnect();
      theme.disconnect();
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerdown", move);
      window.removeEventListener("pointerup", up);
      window.removeEventListener("pointercancel", gone);
      document.documentElement.removeEventListener("pointerleave", gone);
      window.removeEventListener("blur", gone);
      window.removeEventListener("keydown", wake);
      window.removeEventListener("scroll", place);
      leaveEngine(engine);
    };
  }, [still, clear]);

  return (
    <div
      ref={host}
      aria-hidden
      data-code-field={still ? "still" : "live"}
      className={cn("k-code-field pointer-events-none overflow-hidden transition-opacity duration-500 motion-reduce:transition-none", ready ? "opacity-100" : "opacity-0", className)}
    />
  );
}

export default CodeField;
