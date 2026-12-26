// Lays out large maps off the main thread (redesign spec 6.5: more than 2,000 files).
import { computeMap, type BuildOptions } from "./buildTree";
import type { CodeMapFile } from "./types";

export interface LayoutRequest {
  seq: number;
  files: CodeMapFile[];
  opts: BuildOptions;
  width: number;
  height: number;
}

self.onmessage = (e: MessageEvent<LayoutRequest>) => {
  const { seq, files, opts, width, height } = e.data;
  const started = performance.now();
  const map = computeMap(files, opts, width, height);
  (self as unknown as Worker).postMessage({ seq, map, ms: performance.now() - started });
};
