// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
using System.Text.RegularExpressions;

namespace Kestiro.Protect;

/// <summary>Decides whether a request value turned a dangerous call into something the app did not write.</summary>
internal sealed class Calls(Rules r)
{
    /// <summary>What a check found: a rule, and whether it may only be recorded.</summary>
    private sealed record Found(string Rule, bool Monitor = false);

    private static readonly Regex Encoded = new("\\A[A-Za-z0-9+/_-]{8,}={0,2}\\z", RegexOptions.CultureInvariant);

    /// <summary>The forms in which an app may use a request value: as sent, trimmed, percent-decoded and from base64.</summary>
    private static List<string> Variants(string v)
    {
        var o = new List<string>(3) { v };
        void Add(string s)
        {
            if (s.Length >= 2 && !o.Contains(s)) o.Add(s);
        }
        Add(v.Trim());
        if (v.Contains('%')) Add(Text.PercentDecode(v));
        if (v.Contains('+')) Add(Text.PercentDecode(v.Replace('+', ' ')));
        if (Encoded.IsMatch(v) && Text.Base64(v) is { } b && Text.Utf8(b) is { } s && s.All(c => c >= 0x20 && c != 0x7f || c is '\t' or '\n' or '\r')) Add(s);
        return o;
    }

    /// <summary>A hit that may block comes before one that may only be recorded.</summary>
    public Hit? Check(IReadOnlyList<Input> inputs, Call c)
    {
        if (c.Kind == "deserialize" && c.Format == "dotnet" && BadType(c.Text)) return r.Calls["app.deserialize"] with { Sample = Text.Clip(c.Text, 200) };
        Hit? weak = null;
        for (int i = 0; i < inputs.Count && i < r.MaxInputs; i++)
        {
            Input x = inputs[i];
            if (x.Value.Length is < 2 or > 1 << 20) continue;
            if (c.Kind is not ("shell" or "web") && Text.Plain(x.Value) && !Encoded.IsMatch(x.Value)) continue;
            foreach (string v in Variants(x.Value))
            {
                Found? f = Value(v, c);
                if (f == null || !r.Calls.TryGetValue(f.Rule, out Hit? rule)) continue;
                Hit h = (rule with { MonitorOnly = f.Monitor || rule.MonitorOnly }).At(x, v);
                if (!h.MonitorOnly) return h;
                weak ??= h;
            }
        }
        return weak;
    }

    private Found? Value(string v, Call c) => c.Kind switch
    {
        "sql" => Sql(v, c.Text, c.Dialect),
        "shell" => c.Args.Count == 0 ? Shell(v, c.Text, c.Platform) : Program(v, c.Args),
        "file" => File(v, c.Text),
        "web" => Web(v, c),
        "deserialize" => Data(v, c),
        "template" => c.Text.Contains(v) && r.Patterns["template_code"].IsMatch(v) ? new Found("app.template") : null,
        _ => null,
    };

    // SQL -------------------------------------------------------------------------------------------------------------

    /// <summary>Kind: s string, q quoted name, w word, n number, c comment, p other.</summary>
    private readonly record struct Token(int Start, int End, char Kind);

    private static bool Word(char c) => char.IsAsciiLetterOrDigit(c) || c is '_' or '$' or '@' || c >= 0x80;

    /// <summary>Where a quoted part ends; past the end when it is not closed.</summary>
    private static int Close(string s, int i, char q, bool escape)
    {
        int n = s.Length, j = i + 1;
        while (j < n)
        {
            char c = s[j];
            if (escape && c == '\\') j += 2;
            else if (c != q) j++;
            else if (j + 1 < n && s[j + 1] == q) j += 2;
            else return j + 1;
        }
        return n + 1;
    }

    private static List<Token> Tokens(string s, string dialect)
    {
        var o = new List<Token>();
        bool mysql = dialect == "mysql";
        int i = 0, n = s.Length;
        while (i < n)
        {
            char c = s[i], d = i + 1 < n ? s[i + 1] : '\0';
            if (c is ' ' or (>= '\t' and <= '\r'))
            {
                i++;
                continue;
            }
            int start = i, j;
            char kind = 'p';
            string? tag;
            if (c == '\'')
            {
                bool e = o.Count > 0 && o[^1] is { Kind: 'w' } p && p.End == i && p.End - p.Start == 1 && (s[i - 1] | 32) == 'e';
                kind = 's';
                i = Close(s, i, '\'', mysql || e);
            }
            else if (c == '"')
            {
                kind = mysql ? 's' : 'q';
                i = Close(s, i, '"', mysql);
            }
            else if (c == '`')
            {
                kind = 'q';
                i = Close(s, i, '`', false);
            }
            else if (c == '[' && dialect == "mssql")
            {
                kind = 'q';
                j = s.IndexOf(']', i);
                i = j >= 0 ? j + 1 : n + 1;
            }
            else if (c == '-' && d == '-' || c == '#' && mysql)
            {
                kind = 'c';
                j = s.IndexOf('\n', i);
                i = j >= 0 ? j : n;
            }
            else if (c == '/' && d == '*')
            {
                kind = 'c';
                j = s.At("*/", i + 2);
                i = j >= 0 ? j + 2 : n;
            }
            else if (c == '$' && dialect == "postgres" && (tag = DollarTag(s, i)) != null)
            {
                kind = 's';
                j = s.At(tag, i + tag.Length);
                i = j >= 0 ? j + tag.Length : n + 1;
            }
            else if (char.IsAsciiDigit(c))
            {
                kind = 'n';
                while (i < n && (Word(s[i]) || s[i] == '.')) i++;
            }
            else if (Word(c))
            {
                kind = 'w';
                while (i < n && Word(s[i])) i++;
            }
            else i++;
            o.Add(new Token(start, i, kind));
        }
        return o;
    }

    private static string? DollarTag(string s, int i)
    {
        for (int j = i + 1; j < s.Length && j < i + 32; j++)
        {
            if (s[j] == '$') return s[i..(j + 1)];
            if (!char.IsAsciiLetter(s[j]) && s[j] != '_') return null;
        }
        return null;
    }

    private static readonly HashSet<string> Statements =
        ["union", "select", "insert", "update", "delete", "drop", "alter", "create", "truncate", "exec", "execute", "or", "and", "xor", "into"];

    /// <summary>A value inside one string, name or number is data. A value that spans several tokens became part of the statement.</summary>
    private Found? Sql(string v, string sql, string dialect)
    {
        string lv = Text.Lower(v), ls = Text.Lower(sql);
        if (!ls.Contains(lv)) return null;
        bool whole = lv.Trim() == ls.Trim();
        List<Token> toks = Tokens(sql, dialect);
        Found? weak = null;
        for (int k = 0, from = 0; k < 16; k++)
        {
            int a = ls.At(lv, from);
            if (a < 0) break;
            from = a + 1;
            int n = Span(ls, toks, a, a + lv.Length);
            if (n == 2) return new Found("app.sql", whole);
            if (n == 1) weak = new Found("app.sql", true);
        }
        return weak;
    }

    /// <summary>Rates a part of a statement: 0 data, 1 unusual, 2 attack.</summary>
    private int Span(string s, List<Token> toks, int a, int b)
    {
        List<Token> x = toks.FindAll(t => t.Start < b && t.End > a);
        int n = x.Count;
        if (n == 0) return 0;
        if (n == 1) return x[0].Kind == 'c' && a <= x[0].Start ? 2 : 0;
        bool crossing = false, comment = false, semi = false, word = false, statement = false, call = false, compare = false, logic = false, value = false;
        int words = 0;
        string left = "", right = "";
        string Of(Token t) => s[t.Start..Math.Min(t.End, s.Length)];
        for (int i = 0; i < n; i++)
        {
            Token t = x[i];
            bool more = i + 1 < n;
            string text = Of(t);
            switch (t.Kind)
            {
                case 's' or 'q':
                    if (t.Start < a || t.End > b) crossing = true;
                    else if (t.Kind == 's') value = true;
                    break;
                case 'c':
                    if (t.Start >= a) comment = true;
                    else crossing = true;
                    break;
                case 'w':
                    words++;
                    if (r.Has("sql_words", text))
                    {
                        word = true;
                        statement = statement || Statements.Contains(text);
                    }
                    if (more && s[x[i + 1].Start] == '(' && x[i + 1].Start < b) call = true;
                    break;
                case 'n':
                    value = true;
                    break;
                default:
                    char c = text[0];
                    if (c == ';') semi = semi || more;
                    else if (c is '=' or '<' or '>')
                    {
                        compare = true;
                        if (i > 0 && more) (left, right) = (Of(x[i - 1]), Of(x[i + 1]));
                    }
                    else if (c is '|' or '&') logic = logic || more && x[i + 1].Start == t.Start + 1 && s[x[i + 1].Start] == c;
                    else if ("+*/%-^!~".Contains(c) && crossing) compare = true;
                    break;
            }
        }
        if (crossing) return comment || semi || word || call || compare || logic ? 2 : 1;
        if (comment || semi || logic) return 2;
        if (word && words == n) return n <= 2 ? 0 : statement ? 2 : 1;
        if (word || compare && (value || left.Length > 0 && left == right)) return 2;
        return compare || call ? 1 : 0;
    }

    // Shell -----------------------------------------------------------------------------------------------------------

    private static readonly Regex Safe = new("\\A[A-Za-z0-9_@%+=:,./]+\\z", RegexOptions.CultureInvariant);
    private static readonly Regex Assign = new("\\A[A-Za-z_][A-Za-z0-9_]*=", RegexOptions.CultureInvariant);
    private static readonly Regex NestedCmd = new("(?:^|[ \\t\\r\\n\"\\\\/])cmd(?:\\.exe)?\"?[ \\t\\r\\n]+(?:/[a-z:]+[ \\t\\r\\n]+)*/[ck][ \\t\\r\\n]+\"",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase | RegexOptions.NonBacktracking);
    private static readonly Regex Nested = new("(?:^|[ \\t\\r\\n;|&/])(?:ba|da|z|k|a)?sh[ \\t\\r\\n]+-[a-z]*c[ \\t\\r\\n]+(['\"])",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    /// <summary>Finds where the value sits in a shell command and whether it could start another command there.</summary>
    private Found? Shell(string v, string cmd, string platform)
    {
        if (v.Length == 0 || !cmd.Contains(v)) return null;
        int lead = cmd.Length - Text.TrimLeft(cmd, " \t\r\n").Length;
        bool first = cmd[lead..].Starts(v);
        if (Safe.IsMatch(v))
        {
            int e = lead + v.Length;
            return first && (cmd.Length == e || " \t\r\n".Contains(cmd[e])) ? new Found("app.shell_whole") : null;
        }
        bool windows = platform == "windows";
        Match m = (windows ? NestedCmd : Nested).Match(cmd);
        if (m.Success)
        {
            // sh -c '...': the quoted part is a command of its own. The outer quotes of cmd /c "..." only hold it together.
            string inner = cmd[(m.Index + m.Length)..];
            int e = inner.LastIndexOf(windows ? '"' : m.Groups[1].Value[0]);
            if (e >= 0) inner = inner[..e];
            Found? f = Shell(v, inner, platform);
            if (windows || f is { Rule: "app.shell" }) return f;
        }
        // state[i] is the quoting before character i: 0 none, 1 in '', 2 in "".
        int n = cmd.Length, q = 0;
        int[] state = new int[n];
        bool[] escaped = new bool[n];
        for (int i = 0; i < n; i++)
        {
            state[i] = q;
            char c = cmd[i];
            if (windows)
            {
                if (c == '"') q = 2 - q;
            }
            else if (q == 1)
            {
                if (c == '\'') q = 0;
            }
            else if (c == '\\')
            {
                if (i + 1 < n)
                {
                    state[++i] = q;
                    escaped[i] = true;
                }
            }
            else if (q == 2)
            {
                if (c == '"') q = 0;
            }
            else if (c == '\'') q = 1;
            else if (c == '"') q = 2;
        }
        Found? weak = null;
        for (int k = 0, from = 0; k < 16; k++)
        {
            int a = cmd.At(v, from);
            if (a < 0) break;
            from = a + 1;
            bool crossed = false, bad = false;
            for (int j = a; j < a + v.Length && !bad; j++)
            {
                if (escaped[j]) continue;
                char c = cmd[j], d = j + 1 < n ? cmd[j + 1] : '\0';
                bool sub = !windows && (c == '`' || c == '$' && (d is '(' or '{'));
                if (state[j] == 1) crossed = crossed || c == '\'';
                else if (state[j] == 2)
                {
                    crossed = crossed || c == '"';
                    bad = sub;
                }
                else if (c == ';' && !windows || c is '|' or '&' or '\n') bad = StartsCommand(cmd[(j + 1)..]);
                else bad = c is '<' or '>' || sub;
            }
            if (bad) return new Found("app.shell");
            if (state[a] == 0 && DangerousOption(v)) return new Found("app.program_option");
            if (crossed) weak = new Found("app.shell", true);
        }
        return weak == null && first ? new Found("app.shell_whole") : weak;
    }

    /// <summary>"a=1&amp;b=2" ends in an assignment, which runs nothing.</summary>
    private static bool StartsCommand(string s)
    {
        s = Text.TrimLeft(s, " \t\r\n;|&");
        if (s.Length == 0) return false;
        int i = Text.IndexOfAny(s, " \t\r\n;|&");
        string w = i < 0 ? s : s[..i], rest = i < 0 ? "" : Text.TrimLeft(s[i..], " \t");
        return !Assign.IsMatch(w) || rest.Length > 0 && !"\r\n;|&".Contains(rest[0]) || Text.IndexOfAny(w, "`(") >= 0;
    }

    private bool DangerousOption(string v)
    {
        foreach (string w in Text.Lower(v).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
        {
            if (w.Starts("-") && r.List("dangerous_options").Exists(o => w == o || w.Starts(o + "=") || (o.Ends(".") || o.Starts("-o")) && w.Starts(o))) return true;
        }
        return false;
    }

    /// <summary>Checks a program started with a list of arguments.</summary>
    private Found? Program(string v, IReadOnlyList<string> args)
    {
        string prog = Rules.CommandWord(Text.Lower(args[0]));
        if (r.Has("shells", prog))
        {
            bool cmd = prog == "cmd";
            for (int i = 1; i + 1 < args.Count; i++)
            {
                string f = Text.Lower(args[i]);
                if (cmd ? f is "/c" or "/k" : f.Length > 1 && f[0] == '-' && f[1] != '-' && f.IndexOf('c') > 0)
                {
                    return Shell(v, string.Join(' ', args.Skip(i + 1)), cmd ? "windows" : "");
                }
            }
        }
        if (v.Length > 1 && args[0].Trim() == v) return new Found("app.shell_whole");
        return args.Skip(1).Any(a => a.Length > 1 && a[0] == '-' && a.Starts(v) && DangerousOption(a)) ? new Found("app.program_option") : null;
    }

    // Files -----------------------------------------------------------------------------------------------------------

    private static string CleanPath(string p)
    {
        p = p.Replace('\\', '/');
        return Text.Lower(Text.Clip(p, 7)) == "file://" ? p[7..] : p;
    }

    private Found? File(string v, string path)
    {
        string vn = CleanPath(v), pn = CleanPath(path);
        if (vn.Length < 2 || pn.Length == 0) return null;
        if (vn.Contains('\0') && pn.Contains(vn)) return new Found("app.file");
        // tail is what is left of the value after its .. steps; up says that they left the starting folder.
        var stack = new List<string>();
        bool up = false;
        foreach (string s in vn.Split('/'))
        {
            if (s == "..")
            {
                if (stack.Count == 0) up = true;
                else stack.RemoveAt(stack.Count - 1);
            }
            else if (s.Length > 0 && s != ".") stack.Add(s);
        }
        string tail = string.Join('/', stack);
        bool EndsPath(string t) => pn == t || pn.Ends("/" + t);
        if (up && (pn.Contains(vn) || tail.Length > 0 && EndsPath(tail))) return new Found("app.file");
        string rel = Text.TrimLeft(vn, "/");
        return rel.Length > 0 && EndsPath(rel) && r.SensitiveFile("/" + rel) ? new Found("app.file_sensitive") : null;
    }

    // Outgoing web requests -------------------------------------------------------------------------------------------

    private Found? Web(string v, Call c)
    {
        string u = Text.Lower(c.Text).Trim(), lv = Text.Lower(v).Trim();
        if (lv.Length < 2) return null;
        Match m = Rules.Scheme.Match(u);
        if (m.Success && r.Has("dangerous_schemes", m.Groups[1].Value)) return lv.Starts(m.Value) ? new Found("app.web_scheme") : null;
        string host = Net.HostOf(u);
        if (host.Length == 0) return null;
        string port = Net.HostPort(u);
        if (c.AllowHosts.Any(a => Text.Lower(a) == host || Text.Lower(a) == port)) return null;
        string kind = r.HostClass(host);
        foreach (string ip in c.Resolved)
        {
            if (kind.Length == 0 && Net.Ip(ip) is { } b) kind = Net.Kind(b);
        }
        return kind.Length > 0 && HostFrom(lv, host) ? new Found("app.web") : null;
    }

    private static bool HostChar(char c) => c is (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-' or '.' or '_';

    /// <summary>Reports whether the value chose the host: it holds the host as a whole name, or an address that means the same one.</summary>
    public static bool HostFrom(string v, string host)
    {
        if (host.Length == 0) return false;
        for (int a = v.At(host); a >= 0; a = v.At(host, a + 1))
        {
            int b = a + host.Length;
            if ((a == 0 || !HostChar(v[a - 1])) && (b == v.Length || !HostChar(v[b]))) return true;
        }
        byte[]? want = Net.Ip(host) ?? Net.Loose(host);
        if (want == null) return false;
        int i = v.At("//");
        string h = Net.HostOf(i >= 0 ? v[i..] : "http://" + v);
        return (Net.Ip(h) ?? Net.Loose(h)) is { } got && got.AsSpan().SequenceEqual(want);
    }

    // Deserialising ---------------------------------------------------------------------------------------------------

    private bool BadType(string name)
    {
        string n = Text.Lower(name.Trim());
        return r.List("dotnet_types").Exists(n.Starts);
    }

    private Found? Data(string v, Call c)
    {
        if (v.Length < 4 || !c.Text.Contains(v) && !v.Contains(c.Text)) return null;
        bool hit = c.Format switch
        {
            "php" => r.Patterns["php_object"].IsMatch(c.Text),
            "yaml" => r.Patterns["yaml_object"].IsMatch(Text.Lower(c.Text)),
            "node" => r.Patterns["node_function"].IsMatch(c.Text),
            "json" => r.Patterns["json_type"].Matches(c.Text).Take(50).Any(m => BadType(m.Groups[1].Value)),
            _ => false,
        };
        return hit ? new Found("app.deserialize") : null;
    }

    /// <summary>The shared cases also hold names of other languages.</summary>
    internal Hit? CheckAny(IReadOnlyList<Input> inputs, Call c)
    {
        (string list, string end, int cut) = c.Format switch
        {
            "java" => ("java_classes", ".", 0),
            "pickle" => ("pickle_globals", ".*", 1),
            "ruby" => ("ruby_classes", "::", 0),
            _ => ("", "", 0),
        };
        bool bad = list.Length > 0 && r.List(list).Exists(g => c.Text == g || g.Ends(end) && c.Text.Starts(g[..^cut]));
        return bad ? r.Calls["app.deserialize"] : Check(inputs, c);
    }
}
