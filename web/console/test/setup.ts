import "@testing-library/jest-dom/vitest";
import { afterEach, expect, vi } from "vitest";
import { cleanup, configure } from "@testing-library/react";
import * as matchers from "vitest-axe/matchers";
import { connection } from "../src/api/connection";

expect.extend(matchers);

// Lazy page chunks load cold on the first render of each file; under a parallel run that can
// take longer than Testing Library's 1 s default, so every file gets the same 5 s budget.
configure({ asyncUtilTimeout: 5000 });

afterEach(() => {
  cleanup();
  document.documentElement.removeAttribute("data-theme");
  window.localStorage.clear();
  connection.reset();
  vi.unstubAllGlobals();
});

// jsdom gaps used by Base UI, cmdk and the virtualizer (same as @kestiro/ui's test setup).
if (!window.matchMedia) {
  Object.defineProperty(window, "matchMedia", {
    writable: true,
    value: (query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: () => {},
      removeListener: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      dispatchEvent: () => false,
    }),
  });
}
class RO {
  observe() {}
  unobserve() {}
  disconnect() {}
}
if (!("ResizeObserver" in window)) {
  Object.defineProperty(window, "ResizeObserver", { writable: true, value: RO });
  Object.defineProperty(globalThis, "ResizeObserver", { writable: true, value: RO });
}
if (!Element.prototype.scrollIntoView) Element.prototype.scrollIntoView = vi.fn();
if (!Element.prototype.hasPointerCapture) Element.prototype.hasPointerCapture = () => false;
if (!Element.prototype.releasePointerCapture) Element.prototype.releasePointerCapture = () => {};
if (!Element.prototype.setPointerCapture) Element.prototype.setPointerCapture = () => {};
if (!(Element.prototype as unknown as { getAnimations?: unknown }).getAnimations) {
  (Element.prototype as unknown as { getAnimations: () => unknown[] }).getAnimations = () => [];
}
if (typeof window.PointerEvent === "undefined") {
  (window as unknown as { PointerEvent: typeof MouseEvent }).PointerEvent = MouseEvent;
}
