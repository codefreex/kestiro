/** A unified diff of two texts for DiffViewer (which reads git's format). Small texts only. */

const CONTEXT = 3;
/** Above this many line pairs the middle is shown as removed and added, not matched line by line. */
const MAX_CELLS = 4_000_000;

type Op = [" " | "-" | "+", string];

const lines = (s: string) => {
  const l = s.replace(/\r\n/g, "\n").split("\n");
  if (l[l.length - 1] === "") l.pop();
  return l;
};

function compare(a: string[], b: string[]): Op[] {
  let head = 0;
  while (head < a.length && head < b.length && a[head] === b[head]) head++;
  let tail = 0;
  while (tail < a.length - head && tail < b.length - head && a[a.length - 1 - tail] === b[b.length - 1 - tail]) tail++;
  const x = a.slice(head, a.length - tail);
  const y = b.slice(head, b.length - tail);
  const mid: Op[] = [];
  if (x.length * y.length > MAX_CELLS) {
    mid.push(...x.map((l): Op => ["-", l]), ...y.map((l): Op => ["+", l]));
  } else {
    // Longest common subsequence, filled from the end.
    const w = y.length + 1;
    const t = new Uint32Array((x.length + 1) * w);
    for (let i = x.length - 1; i >= 0; i--)
      for (let j = y.length - 1; j >= 0; j--) t[i * w + j] = x[i] === y[j] ? t[(i + 1) * w + j + 1]! + 1 : Math.max(t[(i + 1) * w + j]!, t[i * w + j + 1]!);
    let i = 0;
    let j = 0;
    while (i < x.length || j < y.length) {
      if (i < x.length && j < y.length && x[i] === y[j]) {
        mid.push([" ", x[i++]!]);
        j++;
      } else if (i < x.length && (j >= y.length || t[(i + 1) * w + j]! >= t[i * w + j + 1]!)) mid.push(["-", x[i++]!]);
      else mid.push(["+", y[j++]!]);
    }
  }
  return [...a.slice(0, head).map((l): Op => [" ", l]), ...mid, ...a.slice(a.length - tail).map((l): Op => [" ", l])];
}

/** "" when both are the same. `first` is the number of the first line (default 1). */
export function textDiff(path: string, before: string, after: string, first = 1): string {
  const ops = compare(lines(before), lines(after));
  const keep = new Set<number>();
  ops.forEach(([k], i) => {
    if (k !== " ") for (let n = i - CONTEXT; n <= i + CONTEXT; n++) keep.add(n);
  });
  if (keep.size === 0) return "";
  const out = [`--- a/${path}`, `+++ b/${path}`];
  let oldNo = first;
  let newNo = first;
  let hunk: string[] = [];
  let start = [0, 0];
  const flush = () => {
    if (hunk.length === 0) return;
    const count = (skip: string) => hunk.filter((l) => l[0] !== skip).length;
    out.push(`@@ -${start[0]},${count("+")} +${start[1]},${count("-")} @@`, ...hunk);
    hunk = [];
  };
  ops.forEach(([k, l], i) => {
    if (keep.has(i)) {
      if (hunk.length === 0) start = [oldNo, newNo];
      hunk.push(k + l);
    } else flush();
    if (k !== "+") oldNo++;
    if (k !== "-") newNo++;
  });
  flush();
  return out.join("\n") + "\n";
}
