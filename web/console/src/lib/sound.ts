import * as React from "react";

/**
 * UI sounds (docs/prd/24 section 6). Rules:
 * - off by default; the person turns them on in Settings (saved per user, cached locally);
 * - nothing plays before the first click or key press;
 * - at most one sound per 400 ms, except the kill switch;
 * - the same event never plays twice;
 * - every sound has a visual equivalent in the UI, so muting never hides information.
 */
export type SoundName =
  | "critical-alert"
  | "approval-needed"
  | "approved"
  | "blocked"
  | "kill-switch-hold"
  | "kill-switch-engaged"
  | "scan-start"
  | "mission-complete"
  | "brand-sting"
  | "dome-ambient-loop";

export const soundVolumes: Record<SoundName, number> = {
  "critical-alert": 0.7,
  "approval-needed": 0.7,
  approved: 0.6,
  blocked: 0.6,
  "kill-switch-hold": 0.6,
  "kill-switch-engaged": 0.8,
  "scan-start": 0.5,
  "mission-complete": 0.6,
  "brand-sting": 0.5,
  "dome-ambient-loop": 0.22,
};

export const SOUND_STORAGE_KEY = "kestiro.sound";
export const SOUND_SPACING_MS = 400;

type AudioLike = { volume: number; play: () => Promise<void> | void; pause?: () => void; loop?: boolean; currentTime?: number };
type AudioFactory = (src: string) => AudioLike;

/** A sound the caller stops: see SoundPlayer.start. */
export interface SoundHandle {
  stop: () => void;
}

export class SoundPlayer {
  private enabled: boolean;
  private unlocked = false;
  private lastAt = -Infinity;
  private played = new Set<string>();
  private listeners = new Set<() => void>();

  constructor(
    private readonly makeAudio: AudioFactory = (src) => new Audio(src),
    private readonly now: () => number = () => Date.now(),
    private readonly baseUrl: () => string = () => (typeof document !== "undefined" ? document.baseURI : "/"),
  ) {
    let stored: string | null = null;
    try {
      stored = typeof localStorage !== "undefined" ? localStorage.getItem(SOUND_STORAGE_KEY) : null;
    } catch {
      stored = null;
    }
    this.enabled = stored === "on";
  }

  isEnabled(): boolean {
    return this.enabled;
  }

  setEnabled(on: boolean): void {
    if (on === this.enabled) return;
    this.enabled = on;
    try {
      localStorage.setItem(SOUND_STORAGE_KEY, on ? "on" : "off");
    } catch {
      /* storage blocked: the choice still applies for this visit */
    }
    for (const l of this.listeners) l();
  }

  /** Call from the first user gesture (the app wires this to pointerdown and keydown). */
  unlock(): void {
    this.unlocked = true;
  }

  subscribe(l: () => void): () => void {
    this.listeners.add(l);
    return () => this.listeners.delete(l);
  }

  /**
   * Plays a sound when allowed. `eventKey` (an event or finding id) makes sure one event never
   * plays twice. Returns whether it played.
   */
  play(name: SoundName, eventKey?: string): boolean {
    if (!this.enabled || !this.unlocked) return false;
    const key = eventKey ? `${name}:${eventKey}` : undefined;
    if (key && this.played.has(key)) return false;
    const t = this.now();
    const isKill = name === "kill-switch-hold" || name === "kill-switch-engaged";
    if (!isKill && t - this.lastAt < SOUND_SPACING_MS) return false;
    this.lastAt = t;
    if (key) this.played.add(key);
    try {
      const audio = this.makeAudio(new URL(`sounds/${name}.mp3`, this.baseUrl()).toString());
      audio.volume = soundVolumes[name];
      const r = audio.play();
      if (r && typeof (r as Promise<void>).catch === "function") (r as Promise<void>).catch(() => {});
    } catch {
      return false;
    }
    return true;
  }

  /**
   * Starts a sound the caller stops: the kill switch hold sound (stops on release) and the
   * Protection map ambient loop (`loop`). Same opt-in and gesture rules as `play`. Neither waits
   * for nor takes the 400 ms slot: the kill switch is exempt, and the ambient bed sits under the
   * event sounds. Returns null when it did not start.
   */
  start(name: SoundName, opts: { loop?: boolean } = {}): SoundHandle | null {
    if (!this.enabled || !this.unlocked) return null;
    try {
      const audio = this.makeAudio(new URL(`sounds/${name}.mp3`, this.baseUrl()).toString());
      audio.volume = soundVolumes[name];
      if (opts.loop) audio.loop = true;
      const r = audio.play();
      if (r && typeof (r as Promise<void>).catch === "function") (r as Promise<void>).catch(() => {});
      let stopped = false;
      const off = this.subscribe(() => {
        if (!this.enabled) handle.stop();
      });
      const handle: SoundHandle = {
        stop: () => {
          if (stopped) return;
          stopped = true;
          off();
          try {
            audio.pause?.();
            if (typeof audio.currentTime === "number") audio.currentTime = 0;
          } catch {
            /* already gone */
          }
        },
      };
      return handle;
    } catch {
      return null;
    }
  }
}

export const sound = new SoundPlayer();

/** Wire the first-gesture unlock once (main.tsx). */
export function installSoundUnlock(player: SoundPlayer = sound): () => void {
  const unlock = () => {
    player.unlock();
    window.removeEventListener("pointerdown", unlock);
    window.removeEventListener("keydown", unlock);
  };
  window.addEventListener("pointerdown", unlock);
  window.addEventListener("keydown", unlock);
  return unlock;
}

export function useSoundEnabled(player: SoundPlayer = sound): [boolean, (on: boolean) => void] {
  const on = React.useSyncExternalStore(
    (l) => player.subscribe(l),
    () => player.isEnabled(),
    () => false,
  );
  return [on, React.useCallback((v: boolean) => player.setEnabled(v), [player])];
}
