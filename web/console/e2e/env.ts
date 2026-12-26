import { existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

/** Where e2e/stack.mjs keeps test data, logs and screenshots (same rule as the script). */
export const e2eDir = resolve(process.env.KESTIRO_E2E_DIR || join(tmpdir(), "kestiro-e2e-console"));
export const shotsDir = join(e2eDir, "shots");
export const authFile = join(e2eDir, "run", "auth.json");

/** What `node e2e/stack.mjs start` wrote: the running console and its throwaway data. */
export interface StackState {
  pid: number;
  address: string;
  signInUrl: string;
  home: string;
  project: string;
  bin: string;
  dbFile: string;
  e2eDir: string;
  startedAt: string;
}

export function readStackState(): StackState | null {
  const f = join(e2eDir, "run", "state.json");
  if (!existsSync(f)) return null;
  try {
    return JSON.parse(readFileSync(f, "utf8")) as StackState;
  } catch {
    return null;
  }
}

export function stack(): StackState {
  const s = readStackState();
  if (!s) throw new Error(`No console is running for the tests. Start it first: node e2e/stack.mjs start (data in ${e2eDir}).`);
  return s;
}
