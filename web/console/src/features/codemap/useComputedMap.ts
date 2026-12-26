import * as React from "react";
import { computeMap, indexTree, type ComputedMap, type SizeBy, type TreeNode } from "./buildTree";
import type { CodeMapFile } from "./types";

/** Above this many files the layout runs in a Web Worker (redesign spec 6.5). */
export const WORKER_THRESHOLD = 2000;

export interface MapState {
  map: ComputedMap | null;
  index: Map<string, TreeNode>;
  /** Layout time in ms, for the performance notes. */
  layoutMs: number;
  pending: boolean;
}

const EMPTY_INDEX = new Map<string, TreeNode>();

/**
 * Builds and lays out the map for `files` in a `width` × `height` box. Small maps are laid out
 * synchronously; large ones in a worker (falling back to the main thread where workers are
 * missing, as in tests).
 */
export function useComputedMap(files: readonly CodeMapFile[] | undefined, sizeBy: SizeBy, width: number, height: number): MapState {
  const [state, setState] = React.useState<MapState>({ map: null, index: EMPTY_INDEX, layoutMs: 0, pending: true });
  const seq = React.useRef(0);
  const worker = React.useRef<Worker | null>(null);

  React.useEffect(
    () => () => {
      // Forget the worker too: React may mount this hook again (StrictMode) and must not reuse it.
      worker.current?.terminate();
      worker.current = null;
    },
    [],
  );

  React.useEffect(() => {
    if (!files || width <= 0 || height <= 0) return;
    const mine = ++seq.current;
    const opts = { sizeBy };
    const useWorker = files.length > WORKER_THRESHOLD && typeof Worker !== "undefined";
    if (!useWorker) {
      const t0 = performance.now();
      const map = computeMap(files, opts, width, height);
      setState({ map, index: indexTree(map.root), layoutMs: performance.now() - t0, pending: false });
      return;
    }
    setState((s) => ({ ...s, pending: true }));
    try {
      if (!worker.current) worker.current = new Worker(new URL("./layout.worker.ts", import.meta.url), { type: "module" });
    } catch {
      const t0 = performance.now();
      const map = computeMap(files, opts, width, height);
      setState({ map, index: indexTree(map.root), layoutMs: performance.now() - t0, pending: false });
      return;
    }
    const w = worker.current;
    const onMessage = (e: MessageEvent<{ seq: number; map: ComputedMap; ms: number }>) => {
      if (e.data.seq !== mine) return;
      setState({ map: e.data.map, index: indexTree(e.data.map.root), layoutMs: e.data.ms, pending: false });
    };
    // A worker that cannot start or answer never leaves the map hanging: lay it out here instead.
    const onFail = () => {
      worker.current?.terminate();
      worker.current = null;
      if (seq.current !== mine) return;
      const t0 = performance.now();
      const map = computeMap(files, opts, width, height);
      setState({ map, index: indexTree(map.root), layoutMs: performance.now() - t0, pending: false });
    };
    w.addEventListener("message", onMessage);
    w.addEventListener("error", onFail);
    w.addEventListener("messageerror", onFail);
    w.postMessage({ seq: mine, files, opts, width, height });
    return () => {
      w.removeEventListener("message", onMessage);
      w.removeEventListener("error", onFail);
      w.removeEventListener("messageerror", onFail);
    };
  }, [files, sizeBy, width, height]);

  return state;
}

/** Watches an element's content size. */
export function useElementSize<T extends HTMLElement>(): [React.RefCallback<T>, { width: number; height: number }] {
  const [size, setSize] = React.useState({ width: 0, height: 0 });
  const obs = React.useRef<ResizeObserver | null>(null);
  const ref = React.useCallback((el: T | null) => {
    obs.current?.disconnect();
    if (!el) return;
    const read = () => {
      const r = el.getBoundingClientRect();
      setSize((s) => (Math.round(r.width) === s.width && Math.round(r.height) === s.height ? s : { width: Math.round(r.width), height: Math.round(r.height) }));
    };
    read();
    if (typeof ResizeObserver !== "undefined") {
      obs.current = new ResizeObserver(read);
      obs.current.observe(el);
    }
  }, []);
  return [ref, size];
}
