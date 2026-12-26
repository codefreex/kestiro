import type { MissionDetail, MissionEvent, MissionTurn, ToolCall } from "./types";

/** A thread as the run view shows it: the snapshot plus every event applied since. */
export interface RunState {
  detail: MissionDetail;
  calls: ToolCall[];
  /** Notes worth showing once (budget alerts, sources that read like instructions). */
  notices: { seq: number; kind: "budget" | "flagged"; text: string; label?: string }[];
}

function upsert<T extends { id: string }>(list: T[], item: T): T[] {
  const i = list.findIndex((x) => x.id === item.id);
  if (i < 0) return [...list, item];
  const next = list.slice();
  next[i] = { ...list[i], ...item };
  return next;
}

function upsertTurn(turns: MissionTurn[], t: MissionTurn): MissionTurn[] {
  const i = turns.findIndex((x) => x.no === t.no);
  if (i < 0) return [...turns, t].sort((a, b) => a.no - b.no);
  const next = turns.slice();
  const cur = turns[i]!;
  // Keep the longer text: a snapshot of the turn can be older than the deltas already applied.
  const text = Array.from(t.text ?? "").length >= Array.from(cur.text ?? "").length ? t.text : cur.text;
  next[i] = { ...cur, ...t, text, citations: t.citations ?? cur.citations };
  return next;
}

/**
 * Applies one event. Safe to apply an event twice: text pieces carry their offset, and every
 * object is replaced by id.
 */
export function applyEvent(s: RunState, ev: MissionEvent): RunState {
  let d = s.detail;
  let calls = s.calls;
  let notices = s.notices;
  if (ev.status && ev.kind !== "budget.alert") d = { ...d, status: ev.status };
  if (ev.spending) d = { ...d, spending: ev.spending };
  if (ev.seq > d.last_seq) d = { ...d, last_seq: ev.seq };
  switch (ev.kind) {
    case "plan.updated":
      if (ev.plan) d = { ...d, plan: ev.plan };
      break;
    case "text.delta": {
      const no = ev.turn_no;
      if (no == null) break;
      let turns = d.turns;
      let t = turns.find((x) => x.no === no);
      if (!t) {
        t = { no, role: "kestiro", text: "", usd: 0, context_used_pct: 0, state: "streaming", created_at: ev.at };
        turns = upsertTurn(turns, t);
      }
      if (ev.text) {
        const chars = Array.from(t.text ?? "");
        const off = ev.offset ?? chars.length;
        if (off === chars.length) {
          t = { ...t, text: (t.text ?? "") + ev.text };
        } else if (off < chars.length && chars.slice(off, off + Array.from(ev.text).length).join("") !== ev.text) {
          t = { ...t, text: chars.slice(0, off).join("") + ev.text };
        }
      }
      if (ev.citation) {
        const cits = t.citations ?? [];
        if (!cits.some((c) => c.citation_id === ev.citation!.citation_id)) t = { ...t, citations: [...cits, ev.citation] };
      }
      d = { ...d, turns: turns.map((x) => (x.no === no ? t! : x)) };
      break;
    }
    case "thread.started":
    case "turn.started":
    case "turn.finished":
    case "status.changed":
      if (ev.turn) d = { ...d, turns: upsertTurn(d.turns, ev.turn) };
      break;
    case "tool_call.started":
    case "tool_call.finished":
    case "approval.requested":
      if (ev.tool_call) calls = upsert(calls, ev.tool_call);
      break;
    case "span.finished":
    case "approval.decided":
      if (ev.span) d = { ...d, spans: upsert(d.spans, ev.span) };
      break;
    case "finding.recorded":
      if (ev.finding) {
        // A finding the thread saved stays saved when it is seen again.
        const prev = d.findings.find((f) => f.id === ev.finding!.id);
        const relation = prev?.relation === "saved" ? "saved" : (ev.finding.relation ?? prev?.relation);
        const findings = upsert(d.findings, { ...ev.finding, relation });
        // finding_counts counts only the findings this thread saved.
        const counts = { verified: 0, likely: 0, lead: 0 };
        for (const f of findings) if (f.relation === "saved") counts[f.label] += 1;
        d = { ...d, findings, finding_counts: counts };
      }
      break;
    case "source.flagged":
      if (ev.citation && !notices.some((n) => n.kind === "flagged" && n.label === ev.citation!.label)) {
        notices = [...notices, { seq: ev.seq, kind: "flagged", text: ev.text ?? "", label: ev.citation.label }];
      }
      break;
    case "budget.alert":
      if (!notices.some((n) => n.kind === "budget")) notices = [...notices, { seq: ev.seq, kind: "budget", text: ev.text ?? "" }];
      break;
    case "thread.finished":
      d = { ...d, status: ev.status ?? d.status, finished_at: ev.at, error: ev.error ?? d.error };
      break;
  }
  return { detail: d, calls, notices };
}

export function isActive(status: MissionDetail["status"]): boolean {
  return status === "queued" || status === "running" || status === "waiting_for_approval";
}
