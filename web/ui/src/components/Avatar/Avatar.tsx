import * as React from "react";
import { Avatar as BaseAvatar } from "@base-ui/react/avatar";
import { cn } from "../../lib/cn";

export interface AvatarProps {
  /** Person or agent name. Used for initials and the accessible name. */
  name: string;
  src?: string;
  /** Pixel size. Default 28. */
  size?: number;
  /** Agents get a square-ish shape so people and agents never look alike. */
  kind?: "person" | "agent";
  className?: string;
}

export function initials(name: string): string {
  const parts = name.trim().split(/[\s._-]+/).filter(Boolean);
  if (parts.length === 0) return "?";
  if (parts.length === 1) return parts[0]!.slice(0, 2).toUpperCase();
  return (parts[0]![0]! + parts[parts.length - 1]![0]!).toUpperCase();
}

/** A person's photo or initials; agents use a rounded square. */
export function Avatar({ name, src, size = 28, kind = "person", className }: AvatarProps) {
  return (
    <BaseAvatar.Root
      role="img"
      aria-label={name}
      className={cn(
        "inline-flex shrink-0 items-center justify-center overflow-hidden border border-border-2 bg-hover align-middle font-semibold text-text select-none",
        kind === "agent" ? "rounded-[6px]" : "rounded-pill",
        className,
      )}
      style={{ width: size, height: size, fontSize: Math.max(11, Math.round(size * 0.4)) }}
    >
      {src ? <BaseAvatar.Image src={src} alt="" className="size-full object-cover" /> : null}
      <BaseAvatar.Fallback aria-hidden>{initials(name)}</BaseAvatar.Fallback>
    </BaseAvatar.Root>
  );
}
