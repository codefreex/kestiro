import type { Status } from "@kestiro/ui";
import type { MissionStatus } from "./api/types";

/** A task's state in customer words, with the pill shape that goes with it. */
export function statusPill(s: MissionStatus): { status: Status; text: string } {
  switch (s) {
    case "queued":
      return { status: "running", text: "Starting" };
    case "running":
      return { status: "running", text: "Working" };
    case "waiting_for_approval":
      return { status: "waiting", text: "Needs approval" };
    case "finished":
      return { status: "done", text: "Finished" };
    case "failed":
      return { status: "failed", text: "Failed" };
    case "stopped":
      return { status: "stopped", text: "Stopped" };
  }
}
