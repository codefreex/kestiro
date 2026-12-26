const KEYWORDS = new Set([
  "break", "case", "catch", "class", "const", "continue", "def", "else", "export", "false", "for", "from", "func", "function",
  "if", "import", "in", "let", "new", "nil", "null", "package", "return", "true", "try", "type", "var", "while",
]);

type Token = { kind: "plain" | "kw" | "str" | "cmt" | "num"; text: string };

/** Split one line into coloured tokens. Unknown languages stay plain. */
export function tokenize(line: string, language?: string): Token[] {
  if (!language || language === "text" || language === "log") return [{ kind: "plain", text: line || " " }];
  const out: Token[] = [];
  let i = 0;
  const push = (kind: Token["kind"], text: string) => {
    if (text) out.push({ kind, text });
  };
  while (i < line.length) {
    const rest = line.slice(i);
    if (rest.startsWith("//") || (language === "python" && rest.startsWith("#")) || (language === "shell" && rest.startsWith("#"))) {
      push("cmt", rest);
      break;
    }
    const q = rest[0];
    if (q === '"' || q === "'" || q === "`") {
      let j = 1;
      while (j < rest.length && rest[j] !== q) {
        if (rest[j] === "\\") j++;
        j++;
      }
      if (j < rest.length) j++;
      push("str", rest.slice(0, j));
      i += j;
      continue;
    }
    const num = rest.match(/^[0-9]+(?:\.[0-9]+)?/);
    if (num) {
      push("num", num[0]);
      i += num[0].length;
      continue;
    }
    const word = rest.match(/^[A-Za-z_][A-Za-z0-9_]*/);
    if (word) {
      push(KEYWORDS.has(word[0]) ? "kw" : "plain", word[0]);
      i += word[0].length;
      continue;
    }
    push("plain", rest.charAt(0));
    i++;
  }
  return out.length > 0 ? out : [{ kind: "plain", text: " " }];
}

const KIND_CLASS: Record<Token["kind"], string> = {
  plain: "",
  kw: "k-tok-kw",
  str: "k-tok-str",
  cmt: "k-tok-cmt",
  num: "k-tok-num",
};

export function HighlightedLine({ line, language, tokens }: { line: string; language?: string; tokens?: { content: string; color?: string }[] }) {
  if (tokens && tokens.length > 0) {
    return (
      <>
        {tokens.map((t, i) => (
          <span key={i} style={t.color ? { color: t.color } : undefined}>
            {t.content}
          </span>
        ))}
      </>
    );
  }
  return (
    <>
      {tokenize(line, language).map((t, i) => (
        <span key={i} className={KIND_CLASS[t.kind] || undefined}>
          {t.text}
        </span>
      ))}
    </>
  );
}
