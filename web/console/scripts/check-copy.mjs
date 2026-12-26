// Copy check for the console: fails when a string a person can read uses an internal word from
// docs/analysis/prd-gap-analysis.md section 7 (tenant, Iron Dome, L2, false positive, EP-12,
// mock ...) or a banned claim ("100%", "unhackable").
//
// A JavaScript port of the repository's Go guard (scripts/internal/rules + textscan, run by
// scripts/check-copy over every web app), scoped to this package so `pnpm lint` works without Go.
// Keep the rules in step with scripts/internal/rules/rules.go; test/copy.test.ts checks a sample.
//
//   node scripts/check-copy.mjs [--json] [dir ...]   (default: src)
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const reqPrefixes = "ACC|ADM|API|AUT|BEN|BIL|CLI|CMP|CON|DET|DM|DSK|EID|EML|ENT|FIX|GAP|GRD|INT|IRD|LEG|LIC|MET|MKT|MON|ONB|PRT|QA|REC|REL|RLY|SEC|SRV|SUP|TI|UI|UIP|WEB";

/** Ordered most specific first, like the Go list. */
export const COPY_RULES = [
  ["tenant", /\btenants?\b/gi, "organization"],
  ["workspace", /\bworkspaces?\b/gi, "organization"],
  ["iron-dome", /\biron dome\b/gi, "Coverage"],
  ["dome-controller", /\bdome controller\b|\bcommanded control\b/gi, "Response controls"],
  ["dome", /\bdomes?\b/gi, "Coverage"],
  ["sentinel", /\bsentinels?\b/gi, "Scheduled jobs"],
  ["evaluations", /\bEvaluations\b/g, "Model tests"],
  ["mission", /\bmissions?\b/gi, "Task"],
  ["falcon", /\bfalcons?\b/gi, "(remove)"],
  ["level-code", /\bL[0-4]\b/g, "Watch only, Suggest, Ask first, Act and tell me, Fully automatic"],
  ["autonomy-level", /\bautonomy levels?\b/gi, "Automation level"],
  ["ceiling", /\bceilings?\b/gi, "Maximum allowed"],
  ["false-positive", /\bfalse positives?\b/gi, "Not reproduced, or Dismissed"],
  ["dsse", /\bDSSE\b|\b[iI][nN]-[tT][oO][tT][oO]\b|\bpredicateType\b/g, "Signed evidence file"],
  ["cdc", /\bCDC\b|\b[lL]ogical replication slots?\b/g, "Change history"],
  ["crown-jewel", /\bcrown jewels?\b/gi, "Critical system"],
  ["blast-radius", /\bblast radius\b/gi, "Impact limit"],
  ["posture-strip", /\bposture strip\b/gi, "Status bar"],
  ["virtual-patch", /\bvirtual patch(es|ing)?\b/gi, "Temporary block rule"],
  ["canary", /\bcanar(y|ies)\b/gi, "Tripwire"],
  ["holding", /\bHolding\b/g, "Waiting for approval"],
  ["rewind", /\brewind\b|\brecovery center\b/gi, "Recovery"],
  ["shield", /\bShield\b/g, "Runtime monitoring"],
  // "Computers" is allowed (ADR 0003 R8): the console nav word for where threads run.
  ["backend", /\bbackends?\b/gi, "Data location"],
  ["evaluations", /\bEvaluations\b/g, "Model tests"],
  ["byok", /\bBYOK\b/g, "Your own model key"],
  ["entitlement", /\bentitlements?\b/gi, "Plan limit"],
  ["metering", /\bmetering\b/gi, "Usage"],
  ["relay", /\bkestiro relay\b/gi, "Phone and Slack approvals"],
  ["platform", /\bkestiro platform\b/gi, "Kestiro Cloud"],
  ["do-no-harm", /\bdo-no-harm\b/gi, "Safety replay"],
  ["requirement-id", new RegExp(`\\b(OOA-DVL|CTEM)\\b|\\bE(1[0-2]|[1-9])\\b|\\b(${reqPrefixes})-\\d{3}[a-z]?\\b`, "g"), ""],
  ["ep-id", /\bEP-\d+\b/g, "KST-<number>"],
  ["desk", /\bdisclosure desk\b|\bhackbot\b/gi, ""],
  ["upstream-brand", /0security|\b0 labs\b|\bcapy\b|\bzero-web\b|evilpatch/gi, ""],
  ["internal-ids", /\bRLS\b|\bKMS\b|\borg_id\b|\btenant_id\b/g, ""],
  ["placeholder", /\bTODO\b|\b[lL][oO][rR][eE][mM]\b|\b[mM][oO][cC][kK]([sS]|[eE][dD])?\b|\b[sS][tT][uU][bB][sS]?\b/g, ""],
  ["bench-names", /\b(GuardBench|RewindBench|DomeBench)\b/g, "Test results"],
  ["claim-100", /\b100 ?%/g, "a measured, sourced number"],
  ["claim-unhackable", /\bunhackable\b/gi, ""],
  ["claim-any-attack", /\bprevents? (any|every|all) attacks?\b/gi, ""],
];

/**
 * Words the console's own text must not use, on top of the shared list. They stay out of COPY_RULES
 * (which the browser suite also checks against what the server sends) because some server text
 * still uses them; the console's source no longer needs them. Code identifiers such as tool_call
 * or sandbox_run_id do not match.
 */
export const CONSOLE_RULES = [
  ["sandbox", /\bsandbox(es|ed|ing)?\b/gi, "safely, away from your system"],
  ["tool-call", /\btool[ -]calls?\b/gi, "action"],
];

/* ---------------------------------------------------------------- lexer (port of textscan.JSStrings) */

const isIdent = (c) => c !== undefined && /[A-Za-z0-9_$]/.test(c);
const hasLetter = (s) => /[A-Za-z]/.test(s);
const regexWords = new Set(["return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw"]);

function regexAllowed(lastSig, lastWord) {
  if (lastSig === "a") return regexWords.has(lastWord);
  return ["", "(", ",", "=", ":", "[", "!", "&", "|", "?", "{", "}", ";", "+", "-", "*", "%", "~", "^"].includes(lastSig);
}

function looksLikeJSXText(t) {
  const tt = t.trim();
  if (tt === "" || (/[&|:,]/.test(tt) && !tt.includes(" "))) return false;
  if (tt.startsWith(".") || tt.startsWith("&&") || tt.startsWith("?")) return false;
  return true;
}

function before(src, off) {
  const s = src.slice(Math.max(0, off - 120), off).split(/\s+/).filter(Boolean).join(" ");
  return s.length > 48 ? s.slice(s.length - 48) : s;
}

export function jsStrings(file, s) {
  const out = [];
  let line = 1;
  const n = s.length;
  let lastSig = "";
  let lastWord = "";
  const tmplDepth = [];
  let braces = 0;
  const emit = (kind, text, ln, at) => {
    if (text.trim() !== "") out.push({ file, line: ln, kind, text, before: before(s, at) });
  };
  const readTemplate = (i) => {
    let b = "";
    while (i < n) {
      const c = s[i];
      if (c === "\\" && i + 1 < n) {
        b += s[i + 1];
        if (s[i + 1] === "\n") line++;
        i += 2;
        continue;
      }
      if (c === "`") return [i + 1, b];
      if (c === "$" && s[i + 1] === "{") {
        tmplDepth.push(braces);
        braces++;
        return [i + 2, b + " "];
      }
      if (c === "\n") line++;
      b += c;
      i++;
    }
    return [i, b];
  };
  const jsxTextFrom = (i, stops, needTag) => {
    let j = i + 1;
    while (j < n && !stops.includes(s[j])) j++;
    if (j >= n) return null;
    if (needTag ? s[j] === "<" && (s[j + 1] === "/" || isIdent(s[j + 1])) : s[j] === "<" || s[j] === "{") {
      const text = s.slice(i + 1, j);
      if (hasLetter(text) && looksLikeJSXText(text)) return { j, text };
    }
    return null;
  };
  let i = 0;
  while (i < n) {
    const c = s[i];
    if (c === "\n") {
      line++;
      i++;
    } else if (c === "/" && s[i + 1] === "/") {
      while (i < n && s[i] !== "\n") i++;
    } else if (c === "/" && s[i + 1] === "*") {
      i += 2;
      while (i + 1 < n && !(s[i] === "*" && s[i + 1] === "/")) {
        if (s[i] === "\n") line++;
        i++;
      }
      i += 2;
    } else if (c === '"' || c === "'") {
      const start = i;
      const ln = line;
      i++;
      let b = "";
      while (i < n && s[i] !== c && s[i] !== "\n") {
        if (s[i] === "\\" && i + 1 < n) {
          b += s[i + 1];
          i += 2;
          continue;
        }
        b += s[i];
        i++;
      }
      i++;
      emit("js-string", b, ln, start);
      lastSig = c;
      lastWord = "";
    } else if (c === "`") {
      const start = i;
      const ln = line;
      let text;
      [i, text] = readTemplate(i + 1);
      emit("js-string", text, ln, start);
      lastSig = "`";
      lastWord = "";
    } else if (c === "}" && tmplDepth.length > 0 && braces - 1 === tmplDepth[tmplDepth.length - 1]) {
      braces--;
      tmplDepth.pop();
      const start = i;
      const ln = line;
      let text;
      [i, text] = readTemplate(i + 1);
      emit("js-string", text, ln, start);
      lastSig = "`";
      lastWord = "";
    } else if (c === "/" && regexAllowed(lastSig, lastWord)) {
      i++;
      let inClass = false;
      while (i < n && s[i] !== "\n") {
        if (s[i] === "\\") {
          i += 2;
          continue;
        }
        if (s[i] === "[") inClass = true;
        else if (s[i] === "]") inClass = false;
        else if (s[i] === "/" && !inClass) break;
        i++;
      }
      if (s[i] === "/") {
        i++;
        while (i < n && isIdent(s[i])) i++;
      }
      lastSig = ")";
      lastWord = "";
    } else if (c === ">" && i > 0 && s[i - 1] !== "=" && s[i - 1] !== "-") {
      const hit = jsxTextFrom(i, ["<", "{", "}", ";", "(", ")", "="], false);
      if (hit) {
        const lead = hit.text.length - hit.text.trimStart().length;
        emit("jsx-text", hit.text.split(/\s+/).filter(Boolean).join(" "), line + (hit.text.slice(0, lead).match(/\n/g)?.length ?? 0), i + 1);
        line += hit.text.match(/\n/g)?.length ?? 0;
        lastSig = ">";
        lastWord = "";
        i = hit.j;
        continue;
      }
      lastSig = ">";
      lastWord = "";
      i++;
    } else if (c === "{") {
      braces++;
      lastSig = c;
      lastWord = "";
      i++;
    } else if (c === "}") {
      braces--;
      const hit = jsxTextFrom(i, ["<", "{", "}", ";", "(", ")", "=", "'", '"', "`"], true);
      if (hit) {
        const lead = hit.text.length - hit.text.trimStart().length;
        emit("jsx-text", hit.text.split(/\s+/).filter(Boolean).join(" "), line + (hit.text.slice(0, lead).match(/\n/g)?.length ?? 0), i + 1);
        line += hit.text.match(/\n/g)?.length ?? 0;
        lastSig = ">";
        lastWord = "";
        i = hit.j;
        continue;
      }
      lastSig = c;
      lastWord = "";
      i++;
    } else if (isIdent(c)) {
      let j = i;
      while (j < n && isIdent(s[j])) j++;
      lastWord = s.slice(i, j);
      lastSig = "a";
      i = j;
    } else if (c === " " || c === "\t" || c === "\r") {
      i++;
    } else {
      lastSig = c;
      lastWord = "";
      i++;
    }
  }
  return out;
}

/* ---------------------------------------------------------------- prose filter (port of rules.IsProse) */

const classToken = /^[a-z0-9:\-[\]/.%#_!()&>*@=,'"]+$/;
const sqlStart = /^\s*(select|insert|update|delete|create|alter|drop|with|pragma)\s/i;
const skipBefore =
  /(className|class|import|from|require\(|import\(|cn\(|clsx\(|cva\(|twMerge\(|data-testid|key|id|href|to|src|path|queryKey|variant|size|type|role|name|method|mode|as|htmlFor|rel|target|fill|stroke|d|viewBox|xmlns|style|aria-hidden|tabIndex)\s*[=:(]?\s*[{(]?\s*$/;

export function isProse(sn) {
  const t = sn.text.trim();
  if (t === "" || !/[A-Za-z]/.test(t)) return false;
  if (sn.kind === "jsx-text" || sn.kind === "line") return true;
  if (skipBefore.test(sn.before)) return false;
  if (sqlStart.test(t)) return false;
  const hasSpace = /[ \t\n]/.test(t);
  const hasUpper = /[A-Z]/.test(t);
  if (!hasSpace) {
    if (!hasUpper) return false;
    if (/[/._:@#=]/.test(t)) return false;
    return true;
  }
  let classy = true;
  let marked = false;
  for (const tk of t.split(/\s+/)) {
    if (!classToken.test(tk)) {
      classy = false;
      break;
    }
    if (/[-:[]/.test(tk)) marked = true;
  }
  return !(classy && marked);
}

const commandRef = /\b(kestiro|kst) [a-z][a-z0-9-]*( [a-z][a-z0-9-]*)?/g;
export const maskCommandRefs = (s) => s.replace(commandRef, (m) => " ".repeat(m.length));

export function check(snippets) {
  const out = [];
  for (const sn of snippets) {
    const text = maskCommandRefs(sn.text);
    const taken = [];
    for (const [id, re, say] of [...COPY_RULES, ...CONSOLE_RULES]) {
      re.lastIndex = 0;
      for (const m of text.matchAll(re)) {
        const a = m.index;
        const b = a + m[0].length;
        if (taken.some(([x, y]) => a < y && x < b)) continue;
        taken.push([a, b]);
        out.push({ file: sn.file, line: sn.line, rule: id, match: m[0], say, text: sn.text.trim().slice(0, 120) });
      }
    }
  }
  return out;
}

/* ---------------------------------------------------------------- files */

export function isTestFile(rel) {
  const base = rel.split("/").pop();
  if (/\.(test|spec|stories)\./.test(base) || base.endsWith(".map")) return true;
  return rel.split("/").some((p) => p === "test" || p === "tests" || p === "e2e");
}

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (/\.(tsx?|jsx?|mjs)$/.test(name)) out.push(p);
  }
  return out;
}

export function scan(root, dirs) {
  const files = dirs.flatMap((d) => walk(resolve(root, d)));
  const snippets = [];
  for (const f of files) {
    const rel = relative(root, f).split(sep).join("/");
    if (isTestFile(rel)) continue;
    for (const sn of jsStrings(rel, readFileSync(f, "utf8"))) if (isProse(sn)) snippets.push(sn);
  }
  return { files: files.length, problems: check(snippets) };
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const args = process.argv.slice(2);
  const json = args.includes("--json");
  const dirs = args.filter((a) => !a.startsWith("--"));
  const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const { files, problems } = scan(root, dirs.length ? dirs : ["src"]);
  if (json) console.log(JSON.stringify({ problems }, null, 2));
  for (const p of problems) console.error(`${p.file}:${p.line}: ${p.rule} "${p.match}" (use ${p.say || "nothing: never shown"})\n    ${p.text}`);
  if (problems.length) {
    console.error(`check-copy: ${problems.length} problem(s) in ${files} files`);
    process.exit(1);
  }
  console.log(`check-copy: no internal words in ${files} files`);
}
