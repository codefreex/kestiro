import { CodeBlock } from "@kestiro/ui";

const SECRET = /secret|password|token|authorization|api[_-]?key/i;

/** Shows only fields Guard already redacted. Keys that look secret are never printed. */
export function safeJson(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(safeJson);
  if (!value || typeof value !== "object") return value;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    out[k] = SECRET.test(k) ? "[removed]" : safeJson(v);
  }
  return out;
}

export function JsonView({ value, label }: { value: unknown; label: string }) {
  return <CodeBlock code={JSON.stringify(safeJson(value), null, 2)} language="json" label={label} wrap maxHeight={280} />;
}
