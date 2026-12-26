import { describe, expect, it, vi } from "vitest";
import { SoundPlayer, SOUND_STORAGE_KEY } from "../src/lib/sound";

function player(now: { t: number }) {
  const played: string[] = [];
  const p = new SoundPlayer(
    (src) => ({ volume: 1, play: () => void played.push(src.split("/").pop()!) }),
    () => now.t,
    () => "http://127.0.0.1:7420/",
  );
  return { p, played };
}

describe("sound", () => {
  it("is off by default and silent until turned on and unlocked by a gesture", () => {
    const now = { t: 0 };
    const { p, played } = player(now);
    expect(p.isEnabled()).toBe(false);
    expect(p.play("approved")).toBe(false);
    p.setEnabled(true);
    expect(localStorage.getItem(SOUND_STORAGE_KEY)).toBe("on");
    expect(p.play("approved")).toBe(false); // no gesture yet
    p.unlock();
    expect(p.play("approved")).toBe(true);
    expect(played).toEqual(["approved.mp3"]);
  });

  it("plays at most one sound per 400 ms, except the kill switch, and never repeats an event", () => {
    const now = { t: 1000 };
    const { p, played } = player(now);
    p.setEnabled(true);
    p.unlock();
    expect(p.play("critical-alert", "f1")).toBe(true);
    now.t += 100;
    expect(p.play("approval-needed", "a1")).toBe(false);
    expect(p.play("kill-switch-engaged")).toBe(true);
    now.t += 500;
    expect(p.play("critical-alert", "f1")).toBe(false); // same event
    expect(p.play("critical-alert", "f2")).toBe(true);
    expect(played).toEqual(["critical-alert.mp3", "kill-switch-engaged.mp3", "critical-alert.mp3"]);
  });

  it("notifies subscribers when switched", () => {
    const { p } = player({ t: 0 });
    const fn = vi.fn();
    p.subscribe(fn);
    p.setEnabled(true);
    p.setEnabled(true);
    expect(fn).toHaveBeenCalledTimes(1);
  });
});
